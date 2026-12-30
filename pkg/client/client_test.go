// SPDX-License-Identifier: Apache-2.0

package client

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/types/known/timestamppb"

	leasev1 "github.com/mimirsoft/leasehold/gen/leasehold/v1alpha"
	"github.com/mimirsoft/leasehold/pkg/lease"
)

func (h *fakeHandler) Heartbeat(_ context.Context, req *leasev1.HeartbeatRequest) (*leasev1.HeartbeatResponse, error) {
	f := h.f
	f.heartbeats.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.heartbeat != nil {
		return f.heartbeat(req)
	}
	doc, err := f.issue(req.GetLeaseId(), "acme", "solver", "solver-pro", req.GetClientNonce())
	if err != nil {
		return nil, err
	}
	return &leasev1.HeartbeatResponse{Result: &leasev1.HeartbeatResponse_LeaseToken{LeaseToken: toProto(doc)}}, nil
}

func (h *fakeHandler) Checkin(_ context.Context, req *leasev1.CheckinRequest) (*leasev1.CheckinResponse, error) {
	h.f.mu.Lock()
	defer h.f.mu.Unlock()
	h.f.checkins = append(h.f.checkins, req.GetLeaseId())
	return &leasev1.CheckinResponse{}, nil
}

func (f *fakeServer) set(fn func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn()
}

func (f *fakeServer) clientConfig(t *testing.T) Config {
	cfg := f.config()
	cfg.Product, cfg.ProductVersion, cfg.AppVersion = "solver", "2027.03", "2027.03.1"
	cfg.Servers = []string{f.addr()}
	cfg.StateDir = t.TempDir()
	return cfg
}

func newTestClient(t *testing.T, cfg Config) *Client {
	t.Helper()
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func mustCheckout(t *testing.T, c *Client) *Lease {
	t.Helper()
	l, err := c.Checkout(context.Background(), "solver-pro")
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestClientCheckoutAndRelease(t *testing.T) {
	f := newFakeServer(t)
	cfg := f.clientConfig(t)
	cfg.User, cfg.Host = "alice", "ws1"
	c := newTestClient(t, cfg)

	l := mustCheckout(t, c)
	req := f.lastCheckout
	if req.GetVersion() != "2027.03" || req.GetClient().GetUser() != "alice" || req.GetClient().GetHost() != "ws1" ||
		req.GetClient().GetPid() != uint32(os.Getpid()) || req.GetClient().GetAppVersion() != "2027.03.1" || //nolint:gosec // pid
		len(req.GetClientNonce()) != nonceSize || !req.GetClientTime().AsTime().Equal(t0.Add(time.Hour)) {
		t.Errorf("checkout request: %v", req)
	}
	if req.GetLastToken() != nil || req.GetLastSessionCertificate() != nil {
		t.Error("evidence presented on first contact")
	}
	if l.Feature() != "solver-pro" || l.Count() != 1 || l.LicenseID() != f.licenseID || l.Server() != f.addr() ||
		!l.ExpiresAt().Equal(t0.Add(time.Hour+5*time.Minute)) || l.Err() != nil {
		t.Errorf("lease: %+v", l.Token())
	}
	first := l.ID()
	if err := l.Release(); err != nil {
		t.Fatal(err)
	}
	if err := l.Release(); err != nil { // idempotent
		t.Fatal(err)
	}
	if len(f.checkins) != 1 || f.checkins[0] != first {
		t.Errorf("checkins: %v", f.checkins)
	}
	select {
	case <-l.Lost():
		t.Error("Release closed Lost")
	default:
	}

	// The next checkout presents the last token and its certificate as evidence.
	files, _ := filepath.Glob(filepath.Join(cfg.StateDir, "evidence-*.json"))
	if len(files) != 1 {
		t.Fatalf("state files: %v", files)
	}
	if fi, _ := os.Stat(files[0]); fi.Mode().Perm() != 0o600 {
		t.Errorf("state file mode %v", fi.Mode())
	}
	mustCheckout(t, c)
	ev := f.lastCheckout
	if ev.GetLastToken() == nil || !bytes.Equal(ev.GetLastSessionCertificate().GetPayload(), f.cur.doc.Payload) {
		t.Fatalf("evidence: %v", ev)
	}
	if _, err := lease.Verify(docFromProto(ev.GetLastToken()), f.cur.cert.SessionKey); err != nil {
		t.Fatalf("evidence token: %v", err)
	}
	if !strings.Contains(string(ev.GetLastToken().GetPayload()), first) {
		t.Error("evidence isn't the last token")
	}
}

func TestClientRenews(t *testing.T) {
	f := newFakeServer(t)
	f.set(func() { f.ttl, f.hbInterval = 2*time.Second, 1 })
	l := mustCheckout(t, newTestClient(t, f.clientConfig(t)))
	time.Sleep(3500 * time.Millisecond) // past the first token's expiry
	if n := f.heartbeats.Load(); n < 2 {
		t.Errorf("%d heartbeats", n)
	}
	select {
	case <-l.Lost():
		t.Fatalf("lost a renewing lease: %v", l.Err())
	default:
	}
}

func TestClientLostAfterFailedRenewals(t *testing.T) {
	f := newFakeServer(t)
	f.set(func() {
		f.ttl, f.hbInterval = 3*time.Second, 1
		f.heartbeat = func(*leasev1.HeartbeatRequest) (*leasev1.HeartbeatResponse, error) {
			return nil, connect.NewError(connect.CodeUnavailable, "database is locked")
		}
	})
	start := time.Now()
	l := mustCheckout(t, newTestClient(t, f.clientConfig(t)))
	select {
	case <-l.Lost():
	case <-time.After(6 * time.Second):
		t.Fatal("never lost")
	}
	if took := time.Since(start); took < 2900*time.Millisecond {
		t.Errorf("lost after %v, before the lease expired", took)
	}
	if err := l.Err(); !errors.Is(err, ErrLeaseLost) || !strings.Contains(err.Error(), "database is locked") {
		t.Errorf("Err = %v", err)
	}
	if n := f.heartbeats.Load(); n < 2 { // one at the interval, then retries
		t.Errorf("%d heartbeats", n)
	}
	if err := l.Release(); err != nil || len(f.checkins) != 0 {
		t.Errorf("Release after loss: %v, checkins %v", err, f.checkins)
	}
}

func TestClientLostOnRevoke(t *testing.T) {
	f := newFakeServer(t)
	f.set(func() {
		f.hbInterval = 1
		f.heartbeat = func(*leasev1.HeartbeatRequest) (*leasev1.HeartbeatResponse, error) {
			return &leasev1.HeartbeatResponse{Result: &leasev1.HeartbeatResponse_Denial{Denial: &leasev1.Denial{
				Reason: leasev1.DenialReason_DENIAL_REASON_REVOKED, Detail: "revoked by an administrator"}}}, nil
		}
	})
	l := mustCheckout(t, newTestClient(t, f.clientConfig(t)))
	select {
	case <-l.Lost():
	case <-time.After(3 * time.Second): // the token is good for 5 minutes: loss comes from the denial
		t.Fatal("never lost")
	}
	if err := l.Err(); !errors.Is(err, ErrRevoked) || !errors.Is(err, ErrLeaseLost) {
		t.Errorf("Err = %v", err)
	}
}

func TestClientDenied(t *testing.T) {
	f := newFakeServer(t)
	since := t0.Add(-time.Hour)
	f.set(func() {
		f.denyCheckout = &leasev1.Denial{Reason: leasev1.DenialReason_DENIAL_REASON_ALL_SEATS_IN_USE,
			Holders: []*leasev1.SeatHolder{{User: "bob", Host: "ws2", Since: timestamppb.New(since)}}}
	})
	c := newTestClient(t, f.clientConfig(t))
	_, err := c.Checkout(context.Background(), "solver-pro")
	var d *DeniedError
	if !errors.Is(err, ErrAllSeatsInUse) || !errors.Is(err, ErrDenied) || !errors.As(err, &d) ||
		len(d.Holders) != 1 || d.Holders[0].User != "bob" || !d.Holders[0].Since.Equal(since) || d.Server != f.addr() {
		t.Fatalf("Checkout = %v (%+v)", err, d)
	}
	f.set(func() { f.denyCheckout = &leasev1.Denial{Reason: 99, Detail: "new reason"} })
	if _, err := c.Checkout(context.Background(), "solver-pro"); !errors.Is(err, ErrDenied) || !strings.Contains(err.Error(), "new reason") {
		t.Errorf("unknown reason: %v", err)
	}
}

// closedAddr returns an address nothing listens on.
func closedAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestClientTriesServersInOrder(t *testing.T) {
	good := newFakeServer(t)
	foreign := newFakeServer(t) // licensed by another vendor key
	cfg := good.clientConfig(t)
	cfg.Servers = []string{closedAddr(t), foreign.addr(), good.addr()}
	l := mustCheckout(t, newTestClient(t, cfg))
	if l.Server() != good.addr() || foreign.checkouts.Load() != 0 {
		t.Errorf("leased from %s; checkouts sent to the untrusted server: %d", l.Server(), foreign.checkouts.Load())
	}

	cfg.Servers = cfg.Servers[:2]
	_, err := newTestClient(t, cfg).Checkout(context.Background(), "solver-pro")
	if !errors.Is(err, ErrNoServer) || !errors.Is(err, ErrUntrusted) || !strings.Contains(err.Error(), "Config.Servers") {
		t.Errorf("no usable server: %v", err)
	}

	// A refusal from the first server falls through to the next; if all refuse, the
	// first refusal is returned.
	refusing := newFakeServer(t)
	refusing.licenses, refusing.vendorPub = good.licenses, good.vendorPub
	refusing.instPriv = good.instPriv
	refusing.rotate()
	refusing.set(func() {
		refusing.denyCheckout = &leasev1.Denial{Reason: leasev1.DenialReason_DENIAL_REASON_ALL_SEATS_IN_USE}
	})
	cfg.Servers = []string{refusing.addr(), good.addr()}
	if l := mustCheckout(t, newTestClient(t, cfg)); l.Server() != good.addr() {
		t.Errorf("leased from %s", l.Server())
	}
	good.set(func() {
		good.denyCheckout = &leasev1.Denial{Reason: leasev1.DenialReason_DENIAL_REASON_NO_SUCH_FEATURE}
	})
	if _, err := newTestClient(t, cfg).Checkout(context.Background(), "solver-pro"); !errors.Is(err, ErrAllSeatsInUse) {
		t.Errorf("all refuse: %v", err)
	}
}

func TestClientClose(t *testing.T) {
	f := newFakeServer(t)
	c := newTestClient(t, f.clientConfig(t))
	a, b := mustCheckout(t, c), mustCheckout(t, c)
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if len(f.checkins) != 2 || a.ID() == b.ID() {
		t.Errorf("checkins %v", f.checkins)
	}
	if _, err := c.Checkout(context.Background(), "solver-pro"); err == nil {
		t.Error("checkout after Close")
	}
}

func TestNewValidates(t *testing.T) {
	f := newFakeServer(t)
	cfg := f.clientConfig(t)
	cfg.Product = ""
	if _, err := New(cfg); err == nil {
		t.Error("no product")
	}
	cfg = f.clientConfig(t)
	cfg.VendorKeys = []string{"lhpub1:nonsense"}
	if _, err := New(cfg); err == nil {
		t.Error("bad vendor key")
	}
}

func noDiscovery(t *testing.T) {
	t.Helper()
	t.Setenv("LEASEHOLD_ACME_SERVER", "")
	t.Setenv("LEASEHOLD_SERVER", "")
	dir := t.TempDir()
	oldConf, oldSRV := clientConfPath, lookupSRV
	clientConfPath = func(v string) string { return filepath.Join(dir, v, "client.conf") }
	lookupSRV = func(context.Context, string) ([]*net.SRV, error) { return nil, errors.New("no such host") }
	t.Cleanup(func() { clientConfPath, lookupSRV = oldConf, oldSRV })
}

func TestClientNoServers(t *testing.T) {
	noDiscovery(t)
	f := newFakeServer(t)
	cfg := f.clientConfig(t)
	cfg.Servers = nil
	_, err := newTestClient(t, cfg).Checkout(context.Background(), "solver-pro")
	if !errors.Is(err, ErrNoServer) || !strings.Contains(err.Error(), "$LEASEHOLD_ACME_SERVER") {
		t.Errorf("Checkout = %v", err)
	}
}

func TestDiscovery(t *testing.T) {
	ctx := context.Background()
	base := Config{Vendor: "acme-eng"}
	check := func(name string, cfg Config, want, wantSource string) {
		t.Helper()
		got, src, err := discover(ctx, cfg)
		if err != nil || strings.Join(got, ",") != want || src != wantSource {
			t.Errorf("%s: %v from %q, %v; want %s from %q", name, got, src, err, want, wantSource)
		}
	}

	noDiscovery(t)
	check("nothing", base, "", "DNS SRV _leasehold-acme-eng._tcp")

	var srvName string
	lookupSRV = func(_ context.Context, name string) ([]*net.SRV, error) {
		srvName = name
		return []*net.SRV{{Target: "lh1.example.com.", Port: 7470}, {Target: "lh2.example.com.", Port: 7500}}, nil
	}
	check("SRV", base, "lh1.example.com:7470,lh2.example.com:7500", "DNS SRV _leasehold-acme-eng._tcp")
	if srvName != "_leasehold-acme-eng._tcp" {
		t.Errorf("SRV name %q", srvName)
	}

	conf := clientConfPath("acme-eng")
	if err := os.MkdirAll(filepath.Dir(conf), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(conf, []byte("# license servers\n\nserver lh-a.corp\nserver lh-b.corp:7600\ntimeout 5s\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	check("client.conf", base, "lh-a.corp:7470,lh-b.corp:7600", conf)

	t.Setenv("LEASEHOLD_SERVER", "generic:1")
	check("generic env", base, "generic:1", "$LEASEHOLD_SERVER")
	t.Setenv("LEASEHOLD_ACME_ENG_SERVER", " 10.0.0.5 , [fd00::1]:7471,::1 ")
	check("vendor env", base, "10.0.0.5:7470,[fd00::1]:7471,[::1]:7470", "$LEASEHOLD_ACME_ENG_SERVER")

	withServers := base
	withServers.Servers, withServers.DefaultPort = []string{"lh.local"}, 9000
	check("Config.Servers", withServers, "lh.local:9000", "Config.Servers")

	for _, bad := range []string{"host:99999", "host:x", "a b"} {
		cfg := base
		cfg.Servers = []string{bad}
		if _, _, err := discover(ctx, cfg); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	t.Setenv("LEASEHOLD_ACME_ENG_SERVER", "")
	t.Setenv("LEASEHOLD_SERVER", "")
	if err := os.WriteFile(conf, []byte("server\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := discover(ctx, base); err == nil || !strings.Contains(err.Error(), "client.conf:1") {
		t.Errorf("bad client.conf: %v", err)
	}
}

func TestStateCache(t *testing.T) {
	f := newFakeServer(t)
	dir := filepath.Join(t.TempDir(), "state")
	s := stateCache{dir: dir}
	tok := f.cur.doc
	if err := s.save("abc123", tok, f.cur.doc); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("state dir: %v, %v", fi, err)
	}
	gotTok, gotCert := s.load("abc123")
	if !bytes.Equal(gotTok.GetPayload(), tok.Payload) || gotCert.GetKeyId() != f.cur.doc.KeyID {
		t.Errorf("load: %v %v", gotTok, gotCert)
	}
	if a, b := s.load("other"); a != nil || b != nil {
		t.Error("evidence for another instance")
	}
	for _, bad := range []string{"../escape", "", "a/b"} {
		if err := s.save(bad, tok, tok); err != nil {
			t.Error(err)
		}
		if a, _ := s.load(bad); a != nil {
			t.Errorf("key id %q used", bad)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "evidence-abc123.json"), []byte("{garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if a, _ := s.load("abc123"); a != nil {
		t.Error("damaged file loaded")
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".evidence-*")); len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}

	t.Setenv("XDG_STATE_HOME", "/var/state-test")
	if got := stateDir(Config{Vendor: "acme"}); got != "/var/state-test/leasehold/acme" {
		t.Errorf("stateDir = %q", got)
	}
	if got := stateDir(Config{Vendor: "acme", StateDir: StateOff}); got != "" {
		t.Errorf("off: %q", got)
	}
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("HOME", "/home/u")
	if got := stateDir(Config{Vendor: "acme"}); got != "/home/u/.local/state/leasehold/acme" {
		t.Errorf("stateDir without XDG_STATE_HOME = %q", got)
	}
}
