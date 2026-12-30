// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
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
