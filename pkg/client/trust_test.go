// SPDX-License-Identifier: Apache-2.0

package client

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"google.golang.org/protobuf/types/known/timestamppb"

	leasev1 "github.com/mimirsoft/leasehold/gen/leasehold/v1alpha"
	"github.com/mimirsoft/leasehold/gen/leasehold/v1alpha/leaseholdv1alphaconnect"
	"github.com/mimirsoft/leasehold/pkg/lease"
	"github.com/mimirsoft/leasehold/pkg/license"
	"github.com/mimirsoft/leasehold/pkg/session"
	"github.com/mimirsoft/leasehold/pkg/sigdoc"
)

var t0 = time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)

func init() { minRefreshInterval = 0 } // tests rotate faster than any real server

func newEd25519(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func selfSigned(t *testing.T, key crypto.Signer) *tls.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "leaseholdd test"},
		NotBefore: t0.Add(-time.Hour), NotAfter: t0.Add(48 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// fakeSession is one session of the fake server: a session key, a TLS key, and the
// certificate tying them to the instance key.
type fakeSession struct {
	priv ed25519.PrivateKey
	cert *session.Certificate
	doc  *sigdoc.Document
	tls  *tls.Certificate
}

// fakeServer is a leaseholdd stand-in whose keys and answers the test controls.
type fakeServer struct {
	t         *testing.T
	vendorPub ed25519.PublicKey
	vendorKey ed25519.PrivateKey
	instPriv  ed25519.PrivateKey
	licenses  [][]byte
	licenseID string

	mu          sync.Mutex
	cur, prev   *fakeSession
	presentTLS  *tls.Certificate   // set: present this key instead of the session's (MITM)
	mutateToken func(*lease.Token) // set: alter tokens before signing
	mutateInfo  func(*leasev1.GetServerInfoResponse)
	checkouts   atomic.Int32 // Checkout requests that reached the handler
	srv         *httptest.Server

	// For the Client tests (client_test.go).
	ttl          time.Duration                                                       // token lifetime; zero means 5 minutes
	hbInterval   int                                                                 // heartbeat seconds; zero means 60
	denyCheckout *leasev1.Denial                                                     // set: refuse checkouts with it
	heartbeat    func(*leasev1.HeartbeatRequest) (*leasev1.HeartbeatResponse, error) // set: answer heartbeats with it
	lastCheckout *leasev1.CheckoutRequest
	leaseSeq     int
	heartbeats   atomic.Int32
	checkins     []string // lease ids checked in
}

func newFakeServer(t *testing.T) *fakeServer {
	t.Helper()
	f := &fakeServer{t: t}
	f.vendorPub, f.vendorKey = newEd25519(t)
	var instPub ed25519.PublicKey
	instPub, f.instPriv = newEd25519(t)
	f.licenseID = "01JFX3K9Q2V7T8M4N6P0R5S1W3"
	f.licenses = [][]byte{f.signLicense(f.licenseID, "acme", instPub)}
	f.rotate()

	srv := connect.NewServer()
	leaseholdv1alphaconnect.RegisterLeaseServiceHandler(srv, &fakeHandler{f: f})
	mux := http.NewServeMux()
	connecthttp.Mount(mux, srv)
	f.srv = httptest.NewUnstartedServer(mux)
	f.srv.EnableHTTP2 = true
	f.srv.Config.ErrorLog = log.New(io.Discard, "", 0) // refused handshakes are the point of some tests
	f.srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.presentTLS != nil {
			return f.presentTLS, nil
		}
		return f.cur.tls, nil
	}}
	f.srv.StartTLS()
	// httptest installs its own certificate, which Go prefers over GetCertificate when
	// the client sends no SNI (as with an IP address). Serve only the session's key.
	f.srv.TLS.Certificates = nil
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeServer) signLicense(id, vendor string, inst ed25519.PublicKey) []byte {
	hash := func(b byte) string { return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{b}, 16)) }
	nb, na := license.NewTime(t0.Add(-24*time.Hour)), license.NewTime(t0.Add(30*24*time.Hour))
	l := &license.License{
		FormatVersion: license.FormatVersion, LicenseID: id, Vendor: vendor, Product: "solver",
		Customer: license.Customer{ID: "cust-1", Name: "Example"},
		IssuedAt: nb, NotBefore: &nb, NotAfter: &na,
		Binding: license.Binding{Type: license.BindingServer, InstanceKey: license.Ed25519Key(inst),
			HostID: license.HostID{Scheme: license.HostIDScheme,
				Components: []license.HostComponent{{Kind: "smbios-uuid", Hash: hash(1)}, {Kind: "machine-id", Hash: hash(2)}},
				Policy:     license.MatchPolicy{MinScore: 3}},
			OnFork: license.OnForkWarn},
		Features: []license.Feature{{Name: "solver-pro", Count: 5}},
	}
	data, err := license.Sign(l, f.vendorKey)
	if err != nil {
		f.t.Fatal(err)
	}
	return data
}

func (f *fakeServer) newSession(instKey ed25519.PrivateKey, nb time.Time) *fakeSession {
	f.t.Helper()
	sessPub, sessPriv := newEd25519(f.t)
	tlsKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	spki, _ := session.SPKIHash(&tlsKey.PublicKey)
	inst := license.Ed25519Key(instKey.Public().(ed25519.PublicKey))
	cert := &session.Certificate{FormatVersion: session.FormatVersion, Vendor: "acme", InstanceKeyID: inst.ID(),
		SessionKey: license.Ed25519Key(sessPub), TLSSPKISHA256: spki,
		NotBefore: license.NewTime(nb), NotAfter: license.NewTime(nb.Add(24 * time.Hour)),
		BootNonce: "AAAAAAAAAAAAAAAAAAAAAA"}
	doc, err := session.Issue(cert, instKey)
	if err != nil {
		f.t.Fatal(err)
	}
	return &fakeSession{priv: sessPriv, cert: cert, doc: doc, tls: selfSigned(f.t, tlsKey)}
}

// rotate starts a new session, as leaseholdd does every 20 h.
func (f *fakeServer) rotate() {
	s := f.newSession(f.instPriv, t0)
	f.mu.Lock()
	f.prev, f.cur = f.cur, s
	f.mu.Unlock()
}

func (f *fakeServer) addr() string { return f.srv.Listener.Addr().String() }

func (f *fakeServer) config() Config {
	return Config{Vendor: "acme", VendorKeys: []string{license.EncodePublicKey(f.vendorPub)}, Now: func() time.Time { return t0.Add(time.Hour) }}
}

func toProto(d *sigdoc.Document) *leasev1.SignedDocument {
	return &leasev1.SignedDocument{Payload: d.Payload, Alg: d.Alg, KeyId: d.KeyID, Signature: d.Signature}
}

type fakeHandler struct {
	leaseholdv1alphaconnect.UnimplementedLeaseServiceHandler
	f *fakeServer
}

func (h *fakeHandler) GetServerInfo(context.Context, *leasev1.GetServerInfoRequest) (*leasev1.GetServerInfoResponse, error) {
	f := h.f
	f.mu.Lock()
	defer f.mu.Unlock()
	resp := &leasev1.GetServerInfoResponse{Licenses: f.licenses, SessionCertificate: toProto(f.cur.doc),
		ServerTime: timestamppb.New(t0.Add(time.Hour))}
	if f.prev != nil {
		resp.PreviousSessionCertificate = toProto(f.prev.doc)
	}
	if f.mutateInfo != nil {
		f.mutateInfo(resp)
	}
	return resp, nil
}

func (h *fakeHandler) Checkout(_ context.Context, req *leasev1.CheckoutRequest) (*leasev1.CheckoutResponse, error) {
	f := h.f
	f.checkouts.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastCheckout = req
	if f.denyCheckout != nil {
		return &leasev1.CheckoutResponse{Result: &leasev1.CheckoutResponse_Denial{Denial: f.denyCheckout}}, nil
	}
	f.leaseSeq++
	doc, err := f.issue(fmt.Sprintf("01JG%022d", f.leaseSeq-1), req.GetVendor(), req.GetProduct(), req.GetFeature(), req.GetClientNonce())
	if err != nil {
		return nil, err
	}
	return &leasev1.CheckoutResponse{Result: &leasev1.CheckoutResponse_LeaseToken{LeaseToken: toProto(doc)}}, nil
}

// issue signs a token; f.mu must be held.
func (f *fakeServer) issue(leaseID, vendor, product, feature string, nonce []byte) (*sigdoc.Document, error) {
	issued := t0.Add(time.Hour)
	ttl, hb := f.ttl, f.hbInterval
	if ttl == 0 {
		ttl = 5 * time.Minute
	}
	if hb == 0 {
		hb = 60
	}
	tok := &lease.Token{FormatVersion: lease.FormatVersion, LeaseID: leaseID, LicenseID: f.licenseID,
		Vendor: vendor, Product: product, Feature: feature, Count: 1,
		ClientNonce: lease.EncodeNonce(nonce), IssuedAt: license.NewTime(issued),
		ExpiresAt: license.NewTime(issued.Add(ttl)), HeartbeatInterval: hb,
		SessionKeyID: f.cur.cert.SessionKey.ID(), Chain: lease.NewChainPosition(uint64(f.leaseSeq), [32]byte{byte(f.leaseSeq)})} //nolint:gosec // small
	signer := f.cur.priv
	if f.mutateToken != nil {
		f.mutateToken(tok)
		if tok.SessionKeyID != f.cur.cert.SessionKey.ID() && f.prev != nil {
			signer = f.prev.priv
		}
	}
	return lease.Issue(tok, signer)
}

var nonce = []byte("0123456789abcdef")

func checkoutReq() *leasev1.CheckoutRequest {
	return &leasev1.CheckoutRequest{Vendor: "acme", Product: "solver", Feature: "solver-pro", ClientNonce: nonce,
		Client: &leasev1.ClientInfo{User: "alice", Host: "ws1"}}
}

var want = Expect{Product: "solver", Feature: "solver-pro", Nonce: nonce}

func dial(t *testing.T, f *fakeServer, cfg Config) *Conn {
	t.Helper()
	c, err := Dial(context.Background(), f.addr(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func checkout(t *testing.T, c *Conn) *Grant {
	t.Helper()
	resp, err := c.LeaseService().Checkout(context.Background(), checkoutReq())
	if err != nil {
		t.Fatal(err)
	}
	g, err := c.VerifyToken(context.Background(), resp.GetLeaseToken(), want)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestDialAndCheckout(t *testing.T) {
	f := newFakeServer(t)
	for name, opts := range map[string][]connecthttp.Option{"connect": nil, "grpc": {connecthttp.WithGRPC()}} {
		t.Run(name, func(t *testing.T) {
			cfg := f.config()
			cfg.TransportOptions = opts
			c := dial(t, f, cfg)
			s := c.Server()
			if len(s.Licenses) != 1 || s.InstanceKey.ID() != f.cur.cert.InstanceKeyID || len(s.Sessions) != 1 {
				t.Fatalf("server: %+v", s)
			}
			if s.ClockOffset != 0 {
				t.Errorf("clock offset %v", s.ClockOffset)
			}
			g := checkout(t, c)
			if g.License.LicenseID != f.licenseID || g.Token.Feature != "solver-pro" || !bytes.Equal(g.Certificate.Payload, f.cur.doc.Payload) {
				t.Errorf("grant: %+v", g)
			}
		})
	}
}

// TestForeignTLSKey is a man in the middle: it relays the genuine server information
// (which anyone can fetch) but can't present the TLS key the certificate names. The
// connection must fail before the request, and the client's data, reaches it.
func TestForeignTLSKey(t *testing.T) {
	f := newFakeServer(t)
	c := dial(t, f, f.config()) // fetching the information is fine: it carries no client data
	mitmKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.mu.Lock()
	f.presentTLS = selfSigned(t, mitmKey)
	f.mu.Unlock()
	c.CloseIdleConnections()
	_, err := c.LeaseService().Checkout(context.Background(), checkoutReq())
	if err == nil || !strings.Contains(err.Error(), "no valid session certificate of this server names") {
		t.Fatalf("checkout through a foreign key: %v", err)
	}
	if n := f.checkouts.Load(); n != 0 {
		t.Fatalf("%d checkout requests reached the impostor", n)
	}
}

func TestDialRejects(t *testing.T) {
	cases := map[string]func(f *fakeServer, cfg *Config){
		"another vendor key": func(_ *fakeServer, cfg *Config) {
			pub, _ := newEd25519(t)
			cfg.VendorKeys = []string{license.EncodePublicKey(pub)}
		},
		"another vendor id": func(_ *fakeServer, cfg *Config) { cfg.Vendor = "globex" },
		"no licenses": func(f *fakeServer, _ *Config) {
			f.mutateInfo = func(r *leasev1.GetServerInfoResponse) { r.Licenses = nil }
		},
		"licenses for two instances": func(f *fakeServer, _ *Config) {
			other, _ := newEd25519(t)
			f.licenses = append(f.licenses, f.signLicense("01JFX3K9Q2V7T8M4N6P0R5S1W4", "acme", other))
		},
		"certificate from another instance key": func(f *fakeServer, _ *Config) {
			_, other := newEd25519(t)
			s := f.newSession(other, t0)
			f.mutateInfo = func(r *leasev1.GetServerInfoResponse) { r.SessionCertificate = toProto(s.doc) }
		},
		"certificate expired beyond the skew": func(_ *fakeServer, cfg *Config) {
			cfg.Now = func() time.Time { return t0.Add(72 * time.Hour) }
		},
		"no certificate": func(f *fakeServer, _ *Config) {
			f.mutateInfo = func(r *leasev1.GetServerInfoResponse) { r.SessionCertificate = nil }
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFakeServer(t)
			cfg := f.config()
			mutate(f, &cfg)
			if _, err := Dial(context.Background(), f.addr(), cfg); !errors.Is(err, ErrUntrusted) {
				t.Errorf("Dial = %v, want ErrUntrusted", err)
			}
		})
	}
	// A license signed for another vendor's daemon, next to ours, is skipped.
	f := newFakeServer(t)
	f.licenses = append(f.licenses, f.signLicense("01JFX3K9Q2V7T8M4N6P0R5S1W5", "globex", f.instPriv.Public().(ed25519.PublicKey)))
	if c := dial(t, f, f.config()); len(c.Server().Licenses) != 1 {
		t.Errorf("licenses: %d", len(c.Server().Licenses))
	}
	if _, err := Dial(context.Background(), f.addr(), Config{Vendor: "acme"}); err == nil {
		t.Error("Dial without vendor keys")
	}
}

func TestTLS12Refused(t *testing.T) {
	f := newFakeServer(t)
	f.srv.TLS.MaxVersion = tls.VersionTLS12 //nolint:gosec // the server the client must refuse
	f.srv.TLS.MinVersion = tls.VersionTLS12
	if _, err := Dial(context.Background(), f.addr(), f.config()); err == nil {
		t.Fatal("connected over TLS 1.2")
	}
}

// TestRotation: the server rotates its session (new session key and TLS key). A new
// connection presents a key the client hasn't seen; it re-fetches the certificates,
// finds the key named by the new one, and carries on.
func TestRotation(t *testing.T) {
	f := newFakeServer(t)
	c := dial(t, f, f.config())
	old := checkout(t, c)
	f.rotate()
	c.CloseIdleConnections()
	g := checkout(t, c)
	if g.Token.SessionKeyID == old.Token.SessionKeyID || g.Token.SessionKeyID != f.cur.cert.SessionKey.ID() {
		t.Fatalf("token after rotation signed by %s", g.Token.SessionKeyID)
	}
	// The old token still verifies through the previous certificate.
	if _, err := c.VerifyToken(context.Background(), toProto(old.Doc), want); err != nil {
		t.Errorf("token from before the rotation: %v", err)
	}
}

func TestVerifyTokenRejects(t *testing.T) {
	cases := map[string]struct {
		mutate func(f *fakeServer, tok *lease.Token)
		want   Expect
	}{
		"other nonce":   {want: Expect{Product: "solver", Feature: "solver-pro", Nonce: []byte("fedcba9876543210")}},
		"other feature": {want: Expect{Product: "solver", Feature: "solver-basic", Nonce: nonce}},
		"unknown license": {mutate: func(_ *fakeServer, tok *lease.Token) {
			tok.LicenseID = "01JFX3K9Q2V7T8M4N6P0R5S1ZZ"
		}},
		"expired on the server's clock": {mutate: func(_ *fakeServer, tok *lease.Token) {
			tok.IssuedAt, tok.ExpiresAt = license.NewTime(t0), license.NewTime(t0.Add(5*time.Minute))
		}},
		"issued before its certificate": {mutate: func(_ *fakeServer, tok *lease.Token) {
			tok.IssuedAt = license.NewTime(t0.Add(-time.Minute))
		}},
		"issued after its certificate": {mutate: func(_ *fakeServer, tok *lease.Token) {
			tok.IssuedAt, tok.ExpiresAt = license.NewTime(t0.Add(25*time.Hour)), license.NewTime(t0.Add(26*time.Hour))
		}},
		"other vendor": {mutate: func(_ *fakeServer, tok *lease.Token) { tok.Vendor = "globex" }},
		"signed by the previous session, naming the current": {mutate: func(f *fakeServer, tok *lease.Token) {
			// The handler signs with the previous key when the token names another one;
			// make it name the previous one but sign the payload naming the current.
			tok.SessionKeyID = f.prev.cert.SessionKey.ID()
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFakeServer(t)
			f.rotate() // so there is a previous session
			c := dial(t, f, f.config())
			if tc.mutate != nil {
				f.mutateToken = func(tok *lease.Token) { tc.mutate(f, tok) }
			}
			w := want
			if tc.want.Product != "" {
				w = tc.want
			}
			resp, err := c.LeaseService().Checkout(context.Background(), checkoutReq())
			if err != nil {
				t.Fatal(err)
			}
			doc := resp.GetLeaseToken()
			if name == "signed by the previous session, naming the current" {
				doc.KeyId = f.cur.doc.KeyID // claim the current session; the signature is the previous one's
			}
			if _, err := c.VerifyToken(context.Background(), doc, w); !errors.Is(err, ErrBadToken) {
				t.Errorf("VerifyToken = %v, want ErrBadToken", err)
			}
		})
	}

	// A token signed by a session key no certificate names.
	f := newFakeServer(t)
	c := dial(t, f, f.config())
	_, rogue := newEd25519(t)
	tok := &lease.Token{FormatVersion: 1, LeaseID: "L", LicenseID: f.licenseID, Vendor: "acme", Product: "solver",
		Feature: "solver-pro", Count: 1, ClientNonce: lease.EncodeNonce(nonce), IssuedAt: license.NewTime(t0.Add(time.Hour)),
		ExpiresAt: license.NewTime(t0.Add(2 * time.Hour)), HeartbeatInterval: 60,
		SessionKeyID: license.Ed25519Key(rogue.Public().(ed25519.PublicKey)).ID(), Chain: lease.NewChainPosition(1, [32]byte{})}
	doc, _ := lease.Issue(tok, rogue)
	if _, err := c.VerifyToken(context.Background(), toProto(doc), want); !errors.Is(err, ErrBadToken) {
		t.Errorf("rogue session key: %v", err)
	}
	if _, err := c.VerifyToken(context.Background(), nil, want); !errors.Is(err, ErrBadToken) {
		t.Errorf("no token: %v", err)
	}
}

// TestRefreshRateLimited: unknown keys trigger at most one re-fetch per interval, so a
// hostile endpoint can't make the client hammer the server. The fetch in Dial doesn't
// count, so a rotation right after connecting is still followed.
func TestRefreshRateLimited(t *testing.T) {
	minRefreshInterval = time.Hour
	t.Cleanup(func() { minRefreshInterval = 0 })
	f := newFakeServer(t)
	c := dial(t, f, f.config())
	f.rotate()
	c.CloseIdleConnections()
	checkout(t, c) // the first on-demand refresh is allowed
	f.rotate()
	c.CloseIdleConnections()
	if _, err := c.LeaseService().Checkout(context.Background(), checkoutReq()); err == nil || !strings.Contains(err.Error(), "server is not trusted") {
		t.Fatalf("second refresh within the interval: %v", err)
	}
}
