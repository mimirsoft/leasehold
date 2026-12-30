// SPDX-License-Identifier: Apache-2.0

// Package client is the Go SDK for talking to leaseholdd (docs/design/phase1-server.md §7).
//
// Applications use New and Client.Checkout: the SDK finds the servers, verifies them,
// renews leases in the background, and reports a lease it can't keep through
// Lease.Lost. Dial and Conn are the verified, pinned connection underneath, for callers
// that speak the protocol themselves.
//
// The SDK trusts only the vendor public keys compiled into the application:
//
//	vendor key → license → instance key → session certificate → TLS key
//	                                                └── session key → lease token
//
// No CA trust store is involved. Every TLS connection that can carry client data must
// present a key that a verified session certificate names (tls_spki_sha256); the check
// runs inside the TLS handshake, so a connection to anything else is closed before a
// single request byte, and so before any user or host information, is sent.
package client

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"

	leasev1 "github.com/mimirsoft/leasehold/gen/leasehold/v1alpha"
	"github.com/mimirsoft/leasehold/gen/leasehold/v1alpha/leaseholdv1alphaconnect"
	"github.com/mimirsoft/leasehold/pkg/lease"
	"github.com/mimirsoft/leasehold/pkg/license"
	"github.com/mimirsoft/leasehold/pkg/session"
	"github.com/mimirsoft/leasehold/pkg/sigdoc"
)

// DefaultMaxClockSkew is the clock difference tolerated between this machine and the
// server when checking a session certificate's validity window (design §5.4).
const DefaultMaxClockSkew = 24 * time.Hour

// minRefreshInterval limits how often an unknown TLS key or session key makes the
// client re-fetch the server's certificates, so a hostile endpoint can't use it to make
// the client hammer the server.
var minRefreshInterval = time.Second

// ErrUntrusted means the server couldn't prove it holds a license from a vendor key
// this application trusts, or its TLS key isn't the one its session certificate names.
// Nothing but GetServerInfo (which carries no client data) was sent to it.
var ErrUntrusted = errors.New("leasehold: server is not trusted")

// ErrBadToken means a lease token failed verification. A server that is trusted can
// only produce one by malfunctioning, so callers should treat it like ErrUntrusted.
var ErrBadToken = errors.New("leasehold: lease token rejected")

// Config is what an application compiles in. Dial uses only the trust settings (Vendor
// through TransportOptions); New uses all of them.
type Config struct {
	// Vendor is the vendor id the licenses must name.
	Vendor string
	// VendorKeys are the vendor public keys ("lhpub1:...") licenses must be signed with:
	// normally one, the key of this customer's build (ADR-0007).
	VendorKeys []string
	// Product is the product to check out features of (New requires it).
	Product string
	// ProductVersion is checked against each feature's version_max; empty skips it.
	ProductVersion string
	// Servers are "host:port" addresses, tried in order. Empty means discovery:
	// $LEASEHOLD_<VENDOR>_SERVER, $LEASEHOLD_SERVER, /etc/leasehold/<vendor>/client.conf,
	// then DNS SRV _leasehold-<vendor>._tcp (design §7).
	Servers []string
	// DefaultPort is used for addresses without a port; zero means DefaultPort.
	DefaultPort int
	// AppVersion, User and Host describe this process to the server's administrators.
	// User and Host default to the OS user name and host name.
	AppVersion, User, Host string
	// StateDir holds the last lease token of each server, presented as evidence with
	// the next checkout (design §8.2). Empty means $XDG_STATE_HOME/leasehold/<vendor>
	// (or the platform's equivalent); "off" disables it.
	StateDir string
	// Logger receives renewal failures and similar events; nil discards them.
	Logger *slog.Logger
	// MaxClockSkew bounds the clock difference to tolerate when checking session
	// certificates. Zero means DefaultMaxClockSkew.
	MaxClockSkew time.Duration
	// Now is the clock; nil uses time.Now.
	Now func() time.Time
	// HTTPTimeout bounds each request; zero means 30 s.
	HTTPTimeout time.Duration
	// TransportOptions are passed to the connect transport (for example
	// connecthttp.WithGRPC()).
	TransportOptions []connecthttp.Option
}

// Server is what a verified GetServerInfo proves about a server.
type Server struct {
	// InstanceKey is the server's identity, as named by its licenses.
	InstanceKey license.PublicKey
	// Licenses are the installed licenses that verify with a trusted vendor key and are
	// for this vendor. Others (another customer's, say) are left out.
	Licenses []*license.License
	// Sessions are the verified session certificates, current first, then the previous
	// one if the server still offers it (for tokens issued before the last rotation).
	Sessions []*session.Certificate
	// ClockOffset is the server's clock minus ours when the information was fetched.
	// Token expiry is judged on the server's clock, so a wrong local clock doesn't make
	// valid leases look expired.
	ClockOffset time.Duration
	// Chain is the server's event-chain head (informational).
	Chain *leasev1.ChainPosition
	// Docs are the session certificates as signed, aligned with Sessions, for presenting
	// as evidence with a later checkout (design §8.2).
	Docs []*sigdoc.Document
}

// License returns the verified license with the given id, or nil.
func (s *Server) License(id string) *license.License {
	for _, l := range s.Licenses {
		if l.LicenseID == id {
			return l
		}
	}
	return nil
}

// session returns the certificate (and its signed form) whose session key has id.
func (s *Server) session(keyID string) (*session.Certificate, *sigdoc.Document) {
	for i, c := range s.Sessions {
		if c.SessionKey.ID() == keyID {
			return c, s.Docs[i]
		}
	}
	return nil, nil
}

// verifier checks server information against the compiled-in configuration.
type verifier struct {
	vendor string
	ring   *license.KeyRing
	skew   time.Duration
}

func newVerifier(cfg Config) (*verifier, error) {
	if cfg.Vendor == "" {
		return nil, errors.New("leasehold: Config.Vendor is required")
	}
	if len(cfg.VendorKeys) == 0 {
		return nil, errors.New("leasehold: Config.VendorKeys is required")
	}
	var keys []ed25519.PublicKey
	for _, s := range cfg.VendorKeys {
		k, err := license.ParsePublicKey(s)
		if err != nil {
			return nil, fmt.Errorf("leasehold: vendor key: %w", err)
		}
		keys = append(keys, k)
	}
	ring, err := license.NewKeyRing(keys...)
	if err != nil {
		return nil, err
	}
	skew := cfg.MaxClockSkew
	if skew == 0 {
		skew = DefaultMaxClockSkew
	}
	return &verifier{vendor: cfg.Vendor, ring: ring, skew: skew}, nil
}

func untrusted(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrUntrusted, fmt.Sprintf(format, args...))
}

// verify checks a GetServerInfo response (design §7 steps 2–4, without the TLS check,
// which happens per connection).
func (v *verifier) verify(info *leasev1.GetServerInfoResponse, now time.Time) (*Server, error) {
	s := &Server{Chain: info.GetChainHead()}
	var skipped []string
	for _, file := range info.GetLicenses() {
		blocks, err := license.ParseFile(file)
		if err != nil {
			skipped = append(skipped, err.Error())
			continue
		}
		for _, b := range blocks {
			ver, err := license.Verify(b, v.ring)
			switch {
			case err != nil:
				skipped = append(skipped, err.Error())
				continue
			case ver.License.Vendor != v.vendor:
				skipped = append(skipped, fmt.Sprintf("license %s is for vendor %q", ver.License.LicenseID, ver.License.Vendor))
				continue
			case ver.License.Binding.Type != license.BindingServer:
				skipped = append(skipped, fmt.Sprintf("license %s is not server-bound", ver.License.LicenseID))
				continue
			}
			l := ver.License
			if len(s.Licenses) > 0 && !l.Binding.InstanceKey.Equal(s.InstanceKey) {
				return nil, untrusted("licenses name different instance keys (%s, %s)", s.InstanceKey.ID(), l.Binding.InstanceKey.ID())
			}
			s.InstanceKey = l.Binding.InstanceKey
			s.Licenses = append(s.Licenses, l)
		}
	}
	if len(s.Licenses) == 0 {
		detail := "it offered none"
		if len(skipped) > 0 {
			detail = strings.Join(slices.Compact(skipped), "; ")
		}
		return nil, untrusted("no license from a trusted vendor key: %s", detail)
	}

	cur := info.GetSessionCertificate()
	if cur == nil {
		return nil, untrusted("no session certificate")
	}
	certDoc := docFromProto(cur)
	cert, err := session.Verify(certDoc, s.InstanceKey, now, v.skew)
	if err != nil {
		return nil, untrusted("session certificate: %v", err)
	}
	if cert.Vendor != v.vendor {
		return nil, untrusted("session certificate is for vendor %q", cert.Vendor)
	}
	s.Sessions, s.Docs = []*session.Certificate{cert}, []*sigdoc.Document{certDoc}
	// The previous certificate verifies tokens issued before the last rotation. Its
	// validity window is checked per token (issued_at), not now.
	if prev := info.GetPreviousSessionCertificate(); prev != nil {
		prevDoc := docFromProto(prev)
		if pc, err := session.VerifySignature(prevDoc, s.InstanceKey); err == nil && pc.Vendor == v.vendor {
			s.Sessions, s.Docs = append(s.Sessions, pc), append(s.Docs, prevDoc)
		}
	}
	if st := info.GetServerTime(); st != nil {
		s.ClockOffset = st.AsTime().Sub(now)
	}
	return s, nil
}

// pins returns the TLS keys a connection may present at now: those named by session
// certificates valid now (within the skew).
func (v *verifier) pins(s *Server, now time.Time) map[string]bool {
	out := map[string]bool{}
	for _, c := range s.Sessions {
		if !now.Add(v.skew).Before(c.NotBefore.Time) && !now.Add(-v.skew).After(c.NotAfter.Time) {
			out[c.TLSSPKISHA256] = true
		}
	}
	return out
}

func docFromProto(d *leasev1.SignedDocument) *sigdoc.Document {
	return &sigdoc.Document{Payload: d.GetPayload(), Alg: d.GetAlg(), KeyID: d.GetKeyId(), Signature: d.GetSignature()}
}

// Conn is a verified, pinned connection to one leaseholdd (the layer under Client).
type Conn struct {
	addr string
	cfg  Config
	v    *verifier
	now  func() time.Time

	// boot fetches GetServerInfo without a pin: it carries no client data, and what it
	// returns is trusted only after it verifies against the vendor keys.
	boot      leaseholdv1alphaconnect.LeaseServiceClient
	bootHTTP  *http.Client
	pinned    leaseholdv1alphaconnect.LeaseServiceClient
	pinnedTr  *http.Transport
	refreshMu sync.Mutex // serializes refreshes
	lastFetch time.Time  // last on-demand refresh; guarded by refreshMu

	mu     sync.RWMutex // guards server and pinSet
	server *Server
	pinSet map[string]bool
}

func tls13(verify func(tls.ConnectionState) error) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		// The X.509 certificate is self-signed and carries no names: the key is
		// checked against the session certificate instead (VerifyConnection), never
		// against a CA. TLS 1.3 still proves the server holds that key's private half.
		InsecureSkipVerify: true, //nolint:gosec // pinned through the session certificate
		VerifyConnection:   verify,
	}
}

// Dial verifies the server at addr ("host:port") and returns a connection whose
// connections are pinned to it. It sends nothing but GetServerInfo before the server
// has proven itself.
func Dial(ctx context.Context, addr string, cfg Config) (*Conn, error) {
	v, err := newVerifier(cfg)
	if err != nil {
		return nil, err
	}
	c := &Conn{addr: addr, cfg: cfg, v: v, now: cfg.Now}
	if c.now == nil {
		c.now = time.Now
	}
	timeout := cfg.HTTPTimeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	url := "https://" + addr

	bootTr := &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: tls13(nil)}
	c.bootHTTP = &http.Client{Transport: bootTr, Timeout: timeout}
	c.boot = leaseholdv1alphaconnect.NewLeaseServiceClient(connect.NewClient(connecthttp.NewTransport(c.bootHTTP, url, cfg.TransportOptions...)))

	c.pinnedTr = &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: tls13(c.verifyConnection)}
	ph := &http.Client{Transport: c.pinnedTr, Timeout: timeout}
	c.pinned = leaseholdv1alphaconnect.NewLeaseServiceClient(connect.NewClient(connecthttp.NewTransport(ph, url, cfg.TransportOptions...)))

	if err := c.refresh(ctx, true); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// refresh fetches and verifies the server information. Unless forced, it does nothing
// if the last on-demand refresh was less than minRefreshInterval ago.
func (c *Conn) refresh(ctx context.Context, force bool) error {
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()
	if !force {
		// Only on-demand refreshes count: one right after Dial must still be possible,
		// or a rotation just after connecting would lock the client out.
		if !c.lastFetch.IsZero() && time.Since(c.lastFetch) < minRefreshInterval {
			return nil
		}
		c.lastFetch = time.Now()
	}
	info, err := c.boot.GetServerInfo(ctx, &leasev1.GetServerInfoRequest{})
	if err != nil {
		return fmt.Errorf("leasehold: GetServerInfo from %s: %w", c.addr, err)
	}
	now := c.now()
	s, err := c.v.verify(info, now)
	if err != nil {
		return fmt.Errorf("%s: %w", c.addr, err)
	}
	c.mu.Lock()
	c.server, c.pinSet = s, c.v.pins(s, now)
	c.mu.Unlock()
	return nil
}

func (c *Conn) pinnedKey(spki string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.pinSet[spki]
}

// verifyConnection runs inside every pinned TLS handshake (design §7 step 4). A key no
// known certificate names usually means the server rotated its session; the client
// re-fetches the certificates once and checks again. Either way, an unverified
// connection is closed before the request is written.
func (c *Conn) verifyConnection(cs tls.ConnectionState) error {
	if cs.Version != tls.VersionTLS13 || len(cs.PeerCertificates) == 0 {
		return untrusted("not a TLS 1.3 connection with a server key")
	}
	spki, err := session.SPKIHash(cs.PeerCertificates[0].PublicKey)
	if err != nil {
		return untrusted("server key: %v", err)
	}
	if c.pinnedKey(spki) {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := c.refresh(ctx, false); err != nil {
		return err
	}
	if c.pinnedKey(spki) {
		return nil
	}
	return untrusted("%s presented a TLS key that no valid session certificate of this server names", c.addr)
}

// Server returns what the server last proved about itself.
func (c *Conn) Server() *Server {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.server
}

// LeaseService returns the pinned API client. Every call it makes goes over a
// connection verified by verifyConnection.
func (c *Conn) LeaseService() leaseholdv1alphaconnect.LeaseServiceClient { return c.pinned }

// CloseIdleConnections drops idle pinned connections, so the next call handshakes
// again (and picks up the server's current TLS key).
func (c *Conn) CloseIdleConnections() { c.pinnedTr.CloseIdleConnections() }

// Close releases the client's connections.
func (c *Conn) Close() {
	c.pinnedTr.CloseIdleConnections()
	c.bootHTTP.CloseIdleConnections()
}

// Expect is what a token must say for the request it answers.
type Expect struct {
	Product, Feature string
	Nonce            []byte
}

// Grant is a verified lease token.
type Grant struct {
	Token *lease.Token
	// Doc is the token as signed, and Certificate the session certificate that signed
	// it: the pair to present as evidence with the next Checkout (design §8.2).
	Doc, Certificate *sigdoc.Document
	// License is the verified license the token names.
	License *license.License
}

// VerifyToken checks a lease token from Checkout or Heartbeat (design §7 step 5).
func (c *Conn) VerifyToken(ctx context.Context, doc *leasev1.SignedDocument, want Expect) (*Grant, error) {
	if doc == nil {
		return nil, fmt.Errorf("%w: no token", ErrBadToken)
	}
	s := c.Server()
	cert, certDoc := s.session(doc.GetKeyId())
	if cert == nil { // signed by a session we haven't seen: the server rotated since
		if err := c.refresh(ctx, false); err != nil {
			return nil, err
		}
		s = c.Server()
		if cert, certDoc = s.session(doc.GetKeyId()); cert == nil {
			return nil, fmt.Errorf("%w: signed by session key %s, which no session certificate of this server names", ErrBadToken, doc.GetKeyId())
		}
	}
	return verifyToken(s, cert, certDoc, docFromProto(doc), c.cfg.Vendor, want, c.now())
}

func verifyToken(s *Server, cert *session.Certificate, certDoc, doc *sigdoc.Document, vendor string, want Expect, now time.Time) (*Grant, error) {
	tok, err := lease.Verify(doc, cert.SessionKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBadToken, err)
	}
	bad := func(format string, args ...any) (*Grant, error) {
		return nil, fmt.Errorf("%w: %s", ErrBadToken, fmt.Sprintf(format, args...))
	}
	switch {
	case tok.Vendor != vendor:
		return bad("token is for vendor %q", tok.Vendor)
	case tok.Product != want.Product || tok.Feature != want.Feature:
		return bad("token is for %s/%s, requested %s/%s", tok.Product, tok.Feature, want.Product, want.Feature)
	case tok.ClientNonce != lease.EncodeNonce(want.Nonce):
		return bad("token carries another client's nonce")
	}
	l := s.License(tok.LicenseID)
	if l == nil || l.Product != tok.Product {
		return bad("token names license %s, which isn't a trusted license of this server for %s", tok.LicenseID, tok.Product)
	}
	// A token may outlive its certificate (design §5.3), but must have been issued
	// while the certificate was valid.
	if tok.IssuedAt.Before(cert.NotBefore.Time) || tok.IssuedAt.After(cert.NotAfter.Time) {
		return bad("token issued %s, outside its session certificate's validity", tok.IssuedAt.Format(time.RFC3339))
	}
	// Expiry is judged on the server's clock (see Server.ClockOffset).
	if serverNow := now.Add(s.ClockOffset); !tok.ExpiresAt.After(serverNow) {
		return bad("token expired at %s", tok.ExpiresAt.Format(time.RFC3339))
	}
	return &Grant{Token: tok, Doc: doc, Certificate: certDoc, License: l}, nil
}
