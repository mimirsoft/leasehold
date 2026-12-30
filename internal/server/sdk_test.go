// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect/v2/connecthttp"

	leasev1 "github.com/mimirsoft/leasehold/gen/leasehold/v1alpha"
	"github.com/mimirsoft/leasehold/internal/server/adminclient"
	sdk "github.com/mimirsoft/leasehold/pkg/client"
)

// TestSDKPinsRealServer runs the SDK's pinned client against leaseholdd while it
// rotates its session (and so its TLS key) every 200 ms.
func TestSDKPinsRealServer(t *testing.T) {
	cfg := testConfig(t)
	clk := newTestClock(issueTime.Add(time.Hour))
	opts := Options{Config: cfg, Host: fixtureHost(t, "x86-baremetal-nvme"), Now: clk.now,
		SessionRotateAfter: 200 * time.Millisecond}
	vendorPub, _ := startLicensed(t, opts)
	addr := clientAddr(t, cfg.AdminSocket)
	ctx := context.Background()

	for name, proto := range map[string][]connecthttp.Option{"connect": nil, "grpc": {connecthttp.WithGRPC()}} {
		t.Run(name, func(t *testing.T) {
			c, err := sdk.Dial(ctx, addr, sdk.Config{Vendor: "acme", VendorKeys: []string{vendorPub},
				Now: clk.now, TransportOptions: proto})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			alice := newClient("alice-" + name)
			want := sdk.Expect{Product: "solver", Feature: "viewer", Nonce: alice.nonce}
			checkout := func() *sdk.Grant {
				t.Helper()
				resp, err := c.LeaseService().Checkout(ctx, alice.checkout("viewer"))
				if err != nil {
					t.Fatal(err)
				}
				g, err := c.VerifyToken(ctx, resp.GetLeaseToken(), want)
				if err != nil {
					t.Fatal(err)
				}
				return g
			}
			first := checkout()

			// Wait for a rotation, then make the client handshake again with the new key.
			admin := adminclient.New(cfg.AdminSocket)
			deadline := time.Now().Add(5 * time.Second)
			for status(t, admin).GetSessionKeyId() == first.Token.SessionKeyID {
				if time.Now().After(deadline) {
					t.Fatal("no rotation")
				}
				time.Sleep(20 * time.Millisecond)
			}
			c.CloseIdleConnections()
			second := checkout()
			if second.Token.SessionKeyID == first.Token.SessionKeyID {
				t.Error("token after rotation signed by the old session")
			}
			// A renewal verifies too, and a token for another client's nonce doesn't.
			hb, err := c.LeaseService().Heartbeat(ctx, &leasev1.HeartbeatRequest{LeaseId: second.Token.LeaseID, ClientNonce: alice.nonce})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.VerifyToken(ctx, hb.GetLeaseToken(), sdk.Expect{Product: "solver", Feature: "viewer", Nonce: []byte("someone-else-0123")}); !errors.Is(err, sdk.ErrBadToken) {
				t.Errorf("token checked against another nonce: %v", err)
			}
		})
	}

	// An app built for another customer (another vendor key) refuses this server.
	other := newVendor(t)
	if _, err := sdk.Dial(ctx, addr, sdk.Config{Vendor: "acme", VendorKeys: []string{other.pub("cust-2")}}); !errors.Is(err, sdk.ErrUntrusted) {
		t.Errorf("Dial with another customer's key: %v", err)
	}
}

func sdkClient(t *testing.T, cfg sdk.Config) *sdk.Client {
	t.Helper()
	c, err := sdk.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// TestSDKClientEndToEnd drives the high-level SDK against leaseholdd: discovery from the
// environment, typed denials with seat holders, renewals, and release.
func TestSDKClientEndToEnd(t *testing.T) {
	cfg := testConfig(t)
	cfg.HeartbeatInterval = time.Second
	clk := newTestClock(issueTime.Add(time.Hour))
	vendorPub, _ := startLicensed(t, Options{Config: cfg, Host: fixtureHost(t, "x86-baremetal-nvme"), Now: clk.now})
	t.Setenv("LEASEHOLD_ACME_SERVER", clientAddr(t, cfg.AdminSocket))
	admin := adminclient.New(cfg.AdminSocket)
	ctx := context.Background()

	app := func(user string) *sdk.Client {
		return sdkClient(t, sdk.Config{Vendor: "acme", VendorKeys: []string{vendorPub}, Product: "solver",
			ProductVersion: "2027.03", User: user, Host: user + "-pc", StateDir: t.TempDir(), Now: clk.now})
	}
	alice, bob, carol := app("alice"), app("bob"), app("carol")
	la, err := alice.Checkout(ctx, "solver-pro")
	if err != nil {
		t.Fatal(err)
	}
	if la.Attributes()["max_cores"] != "64" || la.Count() != 1 || !la.ExpiresAt().Equal(clk.now().Add(5*time.Minute)) {
		t.Errorf("lease: %+v", la.Token())
	}
	if _, err := bob.Checkout(ctx, "solver-pro"); err != nil {
		t.Fatal(err)
	}
	_, err = carol.Checkout(ctx, "solver-pro")
	var denied *sdk.DeniedError
	if !errors.Is(err, sdk.ErrAllSeatsInUse) || !errors.As(err, &denied) || len(denied.Holders) != 2 {
		t.Fatalf("third checkout: %v", err)
	}
	holders := map[string]bool{}
	for _, h := range denied.Holders {
		holders[h.User+"@"+h.Host] = true
	}
	if !holders["alice@alice-pc"] || !holders["bob@bob-pc"] {
		t.Errorf("holders: %+v", denied.Holders)
	}
	if _, err := carol.Checkout(ctx, "no-such"); !errors.Is(err, sdk.ErrNoSuchFeature) {
		t.Errorf("unknown feature: %v", err)
	}

	// The lease renews every second (heartbeat_interval) and stays held.
	clk.add(30 * time.Second)
	waitUntil(t, "a renewal", func() bool { return la.ExpiresAt().Equal(clk.now().Add(5 * time.Minute)) })
	select {
	case <-la.Lost():
		t.Fatalf("lost: %v", la.Err())
	default:
	}

	// Release frees the seat for carol at once.
	if err := la.Release(); err != nil {
		t.Fatal(err)
	}
	if n := status(t, admin).GetLeasesActive(); n != 1 {
		t.Errorf("leases_active = %d after release", n)
	}
	if _, err := carol.Checkout(ctx, "solver-pro"); err != nil {
		t.Errorf("checkout after release: %v", err)
	}
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestSDKEvidenceCatchesClone: the SDK keeps the last token from a server and presents
// it at its next checkout. Sent to a clone of that server (same instance key), it
// exposes the clone, with no witness code in the application.
func TestSDKEvidenceCatchesClone(t *testing.T) {
	e := newCloneEnv(t, leaseSpec)
	state := t.TempDir() // one application installation
	ctx := context.Background()
	app := func(server string) *sdk.Client {
		return sdkClient(t, sdk.Config{Vendor: "acme", VendorKeys: []string{e.vendor.pub("cust-1")}, Product: "solver",
			Servers: []string{server}, User: "alice", Host: "ws1", StateDir: state, Now: e.clk.now})
	}
	// The app leases from B, then from A, carrying B's token: B's chain has moved past
	// A's, which A can only explain as a copy of itself.
	if _, err := app(clientAddr(t, e.cfgB.AdminSocket)).Checkout(ctx, "viewer"); err != nil {
		t.Fatal(err)
	}
	if _, err := app(clientAddr(t, e.cfgA.AdminSocket)).Checkout(ctx, "viewer"); err != nil {
		t.Fatal(err)
	}
	if r := integrity(t, e.adminA); kinds(r) != violationRollback || !strings.Contains(r.GetEvents()[0].GetDetail(), "moved ahead") {
		t.Fatalf("A's findings: %v", r.GetEvents())
	}
	// Back at B with A's token, B finds out too.
	if _, err := app(clientAddr(t, e.cfgB.AdminSocket)).Checkout(ctx, "viewer"); err != nil {
		t.Fatal(err)
	}
	// (A recorded its finding in its chain, so its token is ahead of B's chain again;
	// which kind B calls it doesn't matter, only that both copies now know.)
	if r := integrity(t, e.adminB); len(r.GetEvents()) != 1 {
		t.Fatalf("B's findings: %v", r.GetEvents())
	}
}

// TestSDKLeaseSurvivesRestart: leaseholdd restarts (new session and TLS key, same
// address); the lease's renewals re-verify the server and carry on.
func TestSDKLeaseSurvivesRestart(t *testing.T) {
	cfg := testConfig(t)
	cfg.HeartbeatInterval = time.Second
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Listen = ln.Addr().String()
	_ = ln.Close()
	clk := newTestClock(issueTime.Add(time.Hour))
	opts := Options{Config: cfg, Host: fixtureHost(t, "x86-baremetal-nvme"), Now: clk.now}
	vendorPub, stop := startLicensed(t, opts)
	clientAddr(t, cfg.AdminSocket)
	app := sdkClient(t, sdk.Config{Vendor: "acme", VendorKeys: []string{vendorPub}, Product: "solver",
		Servers: []string{cfg.Listen}, StateDir: t.TempDir(), Now: clk.now})
	l, err := app.Checkout(context.Background(), "solver-pro")
	if err != nil {
		t.Fatal(err)
	}
	before := l.Token().SessionKeyID

	stop()
	startWith(t, opts)
	clientAddr(t, cfg.AdminSocket)
	clk.add(30 * time.Second)
	waitUntil(t, "a renewal from the restarted server", func() bool { return l.Token().SessionKeyID != before })
	if !l.ExpiresAt().Equal(clk.now().Add(5*time.Minute)) || l.Err() != nil {
		t.Errorf("after restart: expires %v, err %v", l.ExpiresAt(), l.Err())
	}
}
