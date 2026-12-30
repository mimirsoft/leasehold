// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"

	leasev1 "github.com/mimirsoft/leasehold/gen/leasehold/v1alpha"
	"github.com/mimirsoft/leasehold/gen/leasehold/v1alpha/leaseholdv1alphaconnect"
	"github.com/mimirsoft/leasehold/internal/server/adminclient"
	"github.com/mimirsoft/leasehold/pkg/lease"
	"github.com/mimirsoft/leasehold/pkg/license"
	"github.com/mimirsoft/leasehold/pkg/session"
	"github.com/mimirsoft/leasehold/pkg/sigdoc"
)

// testClock is a clock the test moves forward.
type testClock struct{ ns atomic.Int64 }

func newTestClock(t time.Time) *testClock {
	c := &testClock{}
	c.ns.Store(t.UnixNano())
	return c
}

func (c *testClock) now() time.Time      { return time.Unix(0, c.ns.Load()).UTC() }
func (c *testClock) add(d time.Duration) { c.ns.Add(int64(d)) }

// peer records the TLS key the server presented.
type peer struct {
	cert atomic.Pointer[x509.Certificate]
}

// leaseClient connects like the Go SDK will: gRPC over HTTP/2 and TLS 1.3. It doesn't
// verify the X.509 chain (the certificate is self-signed); the test checks the key
// against the session certificate instead, which is what SDK pinning does (task 10).
func leaseClient(addr string, p *peer, opts ...connecthttp.Option) leaseholdv1alphaconnect.LeaseServiceClient {
	tr := &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS13,
			InsecureSkipVerify: true, //nolint:gosec // pinned through the session certificate below
			VerifyConnection: func(cs tls.ConnectionState) error {
				p.cert.Store(cs.PeerCertificates[0])
				return nil
			},
		},
	}
	hc := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	return leaseholdv1alphaconnect.NewLeaseServiceClient(connect.NewClient(connecthttp.NewTransport(hc, "https://"+addr, opts...)))
}

// trustChain is what a client verifies before checking out (design §7).
type trustChain struct {
	instanceKey license.PublicKey
	cert        *session.Certificate
}

func verifyServer(t *testing.T, lc leaseholdv1alphaconnect.LeaseServiceClient, p *peer, vendorPub string, now time.Time) trustChain {
	t.Helper()
	info, err := lc.GetServerInfo(context.Background(), &leasev1.GetServerInfoRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if len(info.GetLicenses()) != 1 || info.GetSessionCertificate() == nil || !info.GetServerTime().AsTime().Equal(now) ||
		info.GetChainHead().GetSeq() == 0 || len(info.GetChainHead().GetHead()) != 32 {
		t.Fatalf("server info: %v", info)
	}
	// vendor key → license → instance key
	vk, err := license.ParsePublicKey(vendorPub)
	if err != nil {
		t.Fatal(err)
	}
	ring, _ := license.NewKeyRing(vk)
	blocks, err := license.ParseFile(info.GetLicenses()[0])
	if err != nil {
		t.Fatal(err)
	}
	v, err := license.Verify(blocks[0], ring)
	if err != nil {
		t.Fatal(err)
	}
	// instance key → session certificate → TLS key
	sc := info.GetSessionCertificate()
	cert, err := session.Verify(&sigdoc.Document{Payload: sc.GetPayload(), Alg: sc.GetAlg(), KeyID: sc.GetKeyId(), Signature: sc.GetSignature()},
		v.License.Binding.InstanceKey, now, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := cert.CheckTLS(p.cert.Load().PublicKey); err != nil {
		t.Fatalf("TLS key isn't the one the session certificate names: %v", err)
	}
	return trustChain{instanceKey: v.License.Binding.InstanceKey, cert: cert}
}

// verifyToken checks a token against the session key (session certificate → token).
func (tc trustChain) verifyToken(t *testing.T, d *leasev1.SignedDocument) *lease.Token {
	t.Helper()
	tok, err := lease.Verify(&sigdoc.Document{Payload: d.GetPayload(), Alg: d.GetAlg(), KeyID: d.GetKeyId(), Signature: d.GetSignature()}, tc.cert.SessionKey)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

const leaseSpec = `product: solver
customer_name: Example Corp
term_days: 365
features:
  - {name: solver-pro, count: 2, version_max: "2027.06", attributes: {max_cores: "64"}}
  - {name: viewer, count: 0, dup_group: user_host}
`

type client struct {
	user  string
	nonce []byte
}

func newClient(user string) client {
	return client{user: user, nonce: []byte(user + "-nonce-0123456789")}
}

func (c client) checkout(feature string) *leasev1.CheckoutRequest {
	return &leasev1.CheckoutRequest{Vendor: "acme", Product: "solver", Feature: feature, Version: "2027.03",
		ClientNonce: c.nonce, Client: &leasev1.ClientInfo{User: c.user, Host: c.user + "-pc", Pid: 4242, AppVersion: "2027.03.1"}}
}

func grant(t *testing.T, lc leaseholdv1alphaconnect.LeaseServiceClient, tc trustChain, req *leasev1.CheckoutRequest) *lease.Token {
	t.Helper()
	resp, err := lc.Checkout(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetDenial() != nil {
		t.Fatalf("checkout for %s denied: %v", req.GetClient().GetUser(), resp.GetDenial())
	}
	return tc.verifyToken(t, resp.GetLeaseToken())
}

func heartbeat(t *testing.T, lc leaseholdv1alphaconnect.LeaseServiceClient, tok *lease.Token, nonce []byte) *leasev1.HeartbeatResponse {
	t.Helper()
	resp, err := lc.Heartbeat(context.Background(), &leasev1.HeartbeatRequest{LeaseId: tok.LeaseID, ClientNonce: nonce})
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// startLicensed starts a daemon, activates it, and installs a license from leaseSpec.
func startLicensed(t *testing.T, opts Options) (vendorPub string, stop func()) {
	t.Helper()
	v := newVendor(t)
	stop = startWith(t, opts)
	c := adminclient.New(opts.Config.AdminSocket)
	file, _ := v.issue(activate(t, c), "cust-1", leaseSpec)
	if _, err := install(c, file, v.pub("cust-1")); err != nil {
		t.Fatal(err)
	}
	return v.pub("cust-1"), stop
}

// clientAddr waits for a session (so TLS handshakes succeed) and returns the client API address.
func clientAddr(t *testing.T, socket string) string {
	t.Helper()
	c := adminclient.New(socket)
	deadline := time.Now().Add(5 * time.Second)
	for {
		st := status(t, c)
		if st.GetSessionKeyId() != "" && st.GetListenAddress() != "" {
			return st.GetListenAddress()
		}
		if time.Now().After(deadline) {
			t.Fatalf("no session or listener: %v", st)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestLeasesEndToEnd(t *testing.T) {
	cfg := testConfig(t)
	clk := newTestClock(issueTime.Add(time.Hour))
	opts := Options{Config: cfg, Host: fixtureHost(t, "x86-baremetal-nvme"), Now: clk.now}
	vendorPub, stop := startLicensed(t, opts)
	var p peer
	lc := leaseClient(clientAddr(t, cfg.AdminSocket), &p, connecthttp.WithGRPC())
	tc := verifyServer(t, lc, &p, vendorPub, clk.now())

	alice, bob, carol := newClient("alice"), newClient("bob"), newClient("carol")
	ta := grant(t, lc, tc, alice.checkout("solver-pro"))
	if ta.Product != "solver" || ta.Feature != "solver-pro" || ta.Count != 1 || ta.Attributes["max_cores"] != "64" ||
		ta.ClientNonce != lease.EncodeNonce(alice.nonce) || ta.HeartbeatInterval != 60 ||
		!ta.ExpiresAt.Equal(clk.now().Add(5*time.Minute)) {
		t.Errorf("token: %+v", ta)
	}
	clk.add(time.Second)
	grant(t, lc, tc, bob.checkout("solver-pro"))
	resp, err := lc.Checkout(context.Background(), carol.checkout("solver-pro"))
	if err != nil {
		t.Fatal(err)
	}
	den := resp.GetDenial()
	if den.GetReason() != leasev1.DenialReason_DENIAL_REASON_ALL_SEATS_IN_USE || len(den.GetHolders()) != 2 || den.GetHolders()[0].GetUser() != "alice" {
		t.Fatalf("third checkout: %v", resp)
	}
	newer := carol.checkout("solver-pro")
	newer.Version = "2027.07"
	if resp, _ := lc.Checkout(context.Background(), newer); resp.GetDenial().GetReason() != leasev1.DenialReason_DENIAL_REASON_VERSION_NOT_COVERED {
		t.Errorf("newer version: %v", resp)
	}

	// Someone who learned alice's lease id can't renew or return it without her nonce.
	_, err = lc.Heartbeat(context.Background(), &leasev1.HeartbeatRequest{LeaseId: ta.LeaseID, ClientNonce: bob.nonce})
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("heartbeat with another nonce: %v", err)
	}
	clk.add(time.Minute)
	ta = tc.verifyToken(t, heartbeat(t, lc, ta, alice.nonce).GetLeaseToken())
	if !ta.ExpiresAt.Equal(clk.now().Add(5 * time.Minute)) {
		t.Errorf("renewed expiry %v", ta.ExpiresAt)
	}
	if n := status(t, adminclient.New(cfg.AdminSocket)).GetLeasesActive(); n != 2 {
		t.Errorf("leases_active = %d", n)
	}

	// Restart: the seats stay taken, and alice renews with the new session's key.
	stop()
	startWith(t, opts)
	lc = leaseClient(clientAddr(t, cfg.AdminSocket), &p, connecthttp.WithGRPC())
	tc2 := verifyServer(t, lc, &p, vendorPub, clk.now())
	if tc2.cert.SessionKey.Equal(tc.cert.SessionKey) || !tc2.instanceKey.Equal(tc.instanceKey) {
		t.Error("a restart must keep the instance key and start a new session")
	}
	if resp, _ := lc.Checkout(context.Background(), carol.checkout("solver-pro")); resp.GetDenial() == nil {
		t.Fatal("a seat was granted twice across the restart")
	}
	clk.add(4*time.Minute - time.Second) // alice heartbeats; bob was killed and never does
	tc2.verifyToken(t, heartbeat(t, lc, ta, alice.nonce).GetLeaseToken())

	// Bob's lease runs out (granted 5 minutes ago), and carol gets his seat.
	clk.add(time.Second)
	tcar := grant(t, lc, tc2, carol.checkout("solver-pro"))
	if hb := heartbeat(t, lc, &lease.Token{LeaseID: "missing"}, nil); hb.GetDenial().GetReason() != leasev1.DenialReason_DENIAL_REASON_LEASE_EXPIRED {
		t.Errorf("unknown lease: %v", hb)
	}

	// Checkin frees the seat at once.
	if _, err := lc.Checkin(context.Background(), &leasev1.CheckinRequest{LeaseId: tcar.LeaseID, ClientNonce: carol.nonce}); err != nil {
		t.Fatal(err)
	}
	grant(t, lc, tc2, bob.checkout("solver-pro"))

	// An unlimited feature with user_host grouping.
	for range 3 {
		grant(t, lc, tc2, alice.checkout("viewer"))
	}
}

func TestCheckoutValidation(t *testing.T) {
	cfg := testConfig(t)
	opts := Options{Config: cfg, Host: fixtureHost(t, "x86-baremetal-nvme"), Now: clock(issueTime.Add(time.Hour))}
	startLicensed(t, opts)
	var p peer
	lc := leaseClient(clientAddr(t, cfg.AdminSocket), &p)
	for name, mutate := range map[string]func(*leasev1.CheckoutRequest){
		"other vendor":  func(r *leasev1.CheckoutRequest) { r.Vendor = "globex" },
		"short nonce":   func(r *leasev1.CheckoutRequest) { r.ClientNonce = []byte("short") },
		"bad version":   func(r *leasev1.CheckoutRequest) { r.Version = "v1-beta" },
		"no feature":    func(r *leasev1.CheckoutRequest) { r.Feature = "" },
		"huge count":    func(r *leasev1.CheckoutRequest) { r.Count = 1 << 20 },
		"long username": func(r *leasev1.CheckoutRequest) { r.Client.User = strings.Repeat("x", 300) },
	} {
		r := newClient("alice").checkout("solver-pro")
		mutate(r)
		if _, err := lc.Checkout(context.Background(), r); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Errorf("%s: %v", name, err)
		}
	}
	resp, err := lc.Checkout(context.Background(), newClient("alice").checkout("no-such-feature"))
	if err != nil || resp.GetDenial().GetReason() != leasev1.DenialReason_DENIAL_REASON_NO_SUCH_FEATURE {
		t.Errorf("unknown feature: %v, %v", resp, err)
	}
}

func TestClientAPIRequiresTLS13(t *testing.T) {
	cfg := testConfig(t)
	startWith(t, Options{Config: cfg, Host: fixtureHost(t, "x86-baremetal-nvme"), Now: clock(issueTime)})
	addr := clientAddr(t, cfg.AdminSocket)
	conn, err := tls.Dial("tcp", addr, &tls.Config{MaxVersion: tls.VersionTLS12, InsecureSkipVerify: true}) //nolint:gosec // testing the refusal
	if err == nil {
		_ = conn.Close()
		t.Fatal("TLS 1.2 handshake succeeded")
	}
	// Plain HTTP isn't served either.
	resp, err := http.Post("http://"+addr+"/leasehold.v1alpha.LeaseService/GetServerInfo", "application/json", strings.NewReader("{}")) //nolint:noctx // test
	if err == nil {
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Fatalf("plain HTTP answered: %s", body)
		}
	}
}

// TestJSONOverHTTP1 is the path a C SDK or curl takes: Connect protocol, JSON body,
// HTTP/1.1.
func TestJSONOverHTTP1(t *testing.T) {
	cfg := testConfig(t)
	startWith(t, Options{Config: cfg, Host: fixtureHost(t, "x86-baremetal-nvme"), Now: clock(issueTime)})
	addr := clientAddr(t, cfg.AdminSocket)
	hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}, //nolint:gosec // test
		TLSNextProto:    map[string]func(string, *tls.Conn) http.RoundTripper{},              // no HTTP/2
	}}
	resp, err := hc.Post("https://"+addr+"/leasehold.v1alpha.LeaseService/GetServerInfo", "application/json", bytes.NewReader([]byte("{}"))) //nolint:noctx // test
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close() //nolint:errcheck // test
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 1 || !strings.Contains(string(body), `"sessionCertificate"`) {
		t.Errorf("JSON GetServerInfo: %s %s %s", resp.Proto, resp.Status, body)
	}
}

func TestNoLeaseWithoutSession(t *testing.T) {
	d := newDaemon(t, Options{Config: testConfig(t), Host: fixtureHost(t, "x86-baremetal-nvme"), Now: clock(issueTime)})
	s := &leaseService{d: d}
	_, err := s.Checkout(context.Background(), newClient("alice").checkout("solver-pro"))
	if connect.CodeOf(err) != connect.CodeUnavailable {
		t.Errorf("checkout without a session: %v", err)
	}
	if len(d.engine.Live(issueTime)) != 0 {
		t.Error("a lease was granted without a token")
	}
}
