// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"time"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/types/known/timestamppb"

	leasev1 "github.com/mimirsoft/leasehold/gen/leasehold/v1alpha"
	"github.com/mimirsoft/leasehold/gen/leasehold/v1alpha/leaseholdv1alphaconnect"
	"github.com/mimirsoft/leasehold/internal/server/leases"
	"github.com/mimirsoft/leasehold/pkg/lease"
	"github.com/mimirsoft/leasehold/pkg/license"
	"github.com/mimirsoft/leasehold/pkg/sigdoc"
)

// maintenanceInterval is how often expired leases are swept and the licenses are
// re-evaluated against the host (so a hardware change takes effect within it).
const maintenanceInterval = 30 * time.Second

// Request limits for the client API.
const (
	minNonce, maxNonce = 16, 64
	maxClientString    = 256
	maxSeatsPerRequest = 10_000
	clientMaxRequest   = 4*sigdoc.MaxPayload + 16<<10
)

// setEntitlements replaces the lease engine's view of the licenses. A non-empty problem
// means the licenses couldn't be evaluated at all; every request is then denied with it.
func (d *Daemon) setEntitlements(ents []leases.Entitlement, problem string) {
	d.entMu.Lock()
	defer d.entMu.Unlock()
	d.ents, d.entProblem = ents, problem
}

func (d *Daemon) entitlements() ([]leases.Entitlement, string) {
	d.entMu.RLock()
	defer d.entMu.RUnlock()
	return d.ents, d.entProblem
}

// maintain sweeps expired leases and re-evaluates the licenses, which also runs the
// clock guard.
func (d *Daemon) maintain(ctx context.Context) {
	swept, err := d.engine.Sweep(ctx, d.now())
	if err != nil {
		d.log.Error("sweeping expired leases", "err", err)
	}
	for _, l := range swept {
		d.log.Info("lease expired without checkin; seats freed", "lease_id", l.LeaseID, "feature", l.Feature,
			"count", l.Count, "user", l.ClientUser, "host", l.ClientHost, "peer", l.PeerAddr)
	}
	if _, _, err := d.evaluateLicenses(ctx); err != nil {
		d.log.Error("evaluating licenses", "err", err)
	}
}

func (d *Daemon) maintenanceLoop(ctx context.Context) {
	t := time.NewTicker(maintenanceInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			d.maintain(ctx)
		}
	}
}

// tlsConfig serves the current session's TLS key: TLS 1.3 only, no fallback (D2).
// Clients pin the key through the session certificate's tls_spki_sha256 (task 10),
// not through the X.509 certificate, which is self-signed and carries no names.
func (d *Daemon) tlsConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			cur, _, problem := d.sessions()
			if cur == nil {
				return nil, fmt.Errorf("no valid session certificate: %s", problem)
			}
			return cur.tlsCert, nil
		},
	}
}

// selfSignedCert wraps the session's TLS key in an X.509 certificate valid for the
// session's window.
func selfSignedCert(key crypto.Signer, vendor string, notBefore, notAfter time.Time) (*tls.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "leaseholdd " + vendor},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// leaseService implements the client API (design §5).
type leaseService struct {
	leaseholdv1alphaconnect.UnimplementedLeaseServiceHandler
	d *Daemon
}

func toProto(doc *sigdoc.Document) *leasev1.SignedDocument {
	if doc == nil {
		return nil
	}
	return &leasev1.SignedDocument{Payload: doc.Payload, Alg: doc.Alg, KeyId: doc.KeyID, Signature: doc.Signature}
}

func (s *leaseService) GetServerInfo(ctx context.Context, _ *leasev1.GetServerInfoRequest) (*leasev1.GetServerInfoResponse, error) {
	installed, err := s.d.store.Licenses(ctx)
	if err != nil {
		return nil, err
	}
	resp := &leasev1.GetServerInfoResponse{ServerTime: timestamppb.New(s.d.now()), ServerVersion: s.d.version}
	for _, l := range installed {
		resp.Licenses = append(resp.Licenses, l.Block)
	}
	cur, prev, _ := s.d.sessions()
	if cur != nil {
		resp.SessionCertificate = toProto(cur.doc)
	}
	if prev != nil {
		resp.PreviousSessionCertificate = toProto(prev.doc)
	}
	head := s.d.store.Head()
	resp.ChainHead = &leasev1.ChainPosition{Seq: head.Seq, Head: head.Head[:]}
	return resp, nil
}

func checkClientString(field, v string, limit int) error {
	if len(v) > limit {
		return invalid("%s longer than %d bytes", field, limit)
	}
	return nil
}

func (s *leaseService) validateCheckout(req *leasev1.CheckoutRequest) error {
	if req.GetVendor() != s.d.cfg.Vendor {
		return invalid("this leaseholdd serves vendor %q, not %q", s.d.cfg.Vendor, req.GetVendor())
	}
	if req.GetProduct() == "" || req.GetFeature() == "" {
		return invalid("product and feature are required")
	}
	if n := len(req.GetClientNonce()); n < minNonce || n > maxNonce {
		return invalid("client_nonce must be %d-%d random bytes", minNonce, maxNonce)
	}
	if req.GetCount() > maxSeatsPerRequest {
		return invalid("count larger than %d", maxSeatsPerRequest)
	}
	if v := req.GetVersion(); v != "" {
		if _, err := license.CompareVersions(v, v); err != nil {
			return invalid("version: %v", err)
		}
	}
	c := req.GetClient()
	for _, e := range []error{
		checkClientString("product", req.GetProduct(), 64),
		checkClientString("feature", req.GetFeature(), 64),
		checkClientString("version", req.GetVersion(), 64),
		checkClientString("client.user", c.GetUser(), maxClientString),
		checkClientString("client.host", c.GetHost(), maxClientString),
		checkClientString("client.app_version", c.GetAppVersion(), 64),
	} {
		if e != nil {
			return e
		}
	}
	return nil
}

// peerAddress is the client's source IP as the server observed it, without the port.
func peerAddress(ctx context.Context) string {
	info, ok := connect.CallInfoForServerContext(ctx)
	if !ok || info.PeerAddr == "" {
		return ""
	}
	if ap, err := netip.ParseAddrPort(info.PeerAddr); err == nil {
		return ap.Addr().Unmap().String()
	}
	if host, _, err := net.SplitHostPort(info.PeerAddr); err == nil {
		return host
	}
	return info.PeerAddr
}

var denialReasons = map[leases.Reason]leasev1.DenialReason{
	leases.NoSuchFeature:     leasev1.DenialReason_DENIAL_REASON_NO_SUCH_FEATURE,
	leases.AllSeatsInUse:     leasev1.DenialReason_DENIAL_REASON_ALL_SEATS_IN_USE,
	leases.VersionNotCovered: leasev1.DenialReason_DENIAL_REASON_VERSION_NOT_COVERED,
	leases.Expired:           leasev1.DenialReason_DENIAL_REASON_EXPIRED,
	leases.LicenseInactive:   leasev1.DenialReason_DENIAL_REASON_LICENSE_INACTIVE,
	leases.Revoked:           leasev1.DenialReason_DENIAL_REASON_REVOKED,
	leases.LeaseExpired:      leasev1.DenialReason_DENIAL_REASON_LEASE_EXPIRED,
}

func denialProto(d *leases.Denial) *leasev1.Denial {
	out := &leasev1.Denial{Reason: denialReasons[d.Reason], Detail: d.Detail}
	for _, h := range d.Holders {
		out.Holders = append(out.Holders, &leasev1.SeatHolder{User: h.User, Host: h.Host, Since: timestamppb.New(h.Since)})
	}
	return out
}

func engineError(err error) error {
	switch {
	case errors.Is(err, leases.ErrNonceMismatch):
		return connect.NewError(connect.CodePermissionDenied, err.Error())
	case errors.Is(err, leases.ErrTooManyLeases):
		return connect.NewError(connect.CodeResourceExhausted, err.Error())
	}
	return err
}

// session returns the session that signs tokens, or why there is none. Leases are only
// granted when a token can be signed, so a client never holds a seat it can't prove.
func (d *Daemon) signingSession() (*activeSession, error) {
	cur, _, problem := d.sessions()
	if cur == nil {
		return nil, connect.NewError(connect.CodeUnavailable, "this server has no valid session certificate: "+problem)
	}
	return cur, nil
}

// token signs a lease token for a grant. If the session was rotated out mid-request,
// it retries once with the new one.
func (d *Daemon) token(g *leases.Grant, now time.Time) (*leasev1.SignedDocument, error) {
	l := g.Lease
	for attempt := 0; ; attempt++ {
		sess, err := d.signingSession()
		if err != nil {
			return nil, err
		}
		doc, err := lease.Issue(&lease.Token{
			FormatVersion: lease.FormatVersion, LeaseID: l.LeaseID, LicenseID: l.LicenseID,
			Vendor: d.cfg.Vendor, Product: l.Product, Feature: l.Feature, Count: l.Count,
			Attributes: g.Attributes, ClientNonce: lease.EncodeNonce(l.ClientNonce),
			IssuedAt: license.NewTime(now), ExpiresAt: license.NewTime(l.ExpiresAt),
			HeartbeatInterval: int(g.Heartbeat / time.Second),
			SessionKeyID:      sess.cert.SessionKey.ID(),
			Chain:             lease.NewChainPosition(g.Chain.Seq, g.Chain.Head),
		}, sess)
		if errors.Is(err, errSessionWiped) && attempt == 0 {
			continue
		}
		return toProto(doc), err
	}
}

func (s *leaseService) Checkout(ctx context.Context, req *leasev1.CheckoutRequest) (*leasev1.CheckoutResponse, error) {
	if err := s.validateCheckout(req); err != nil {
		return nil, err
	}
	if _, err := s.d.signingSession(); err != nil {
		return nil, err
	}
	peer := peerAddress(ctx)
	// Evidence first: under on_fork: deny, a finding must stop this very checkout.
	s.d.checkEvidence(ctx, req.GetLastSessionCertificate(), req.GetLastToken(), peer)
	c := req.GetClient()
	if ct := req.GetClientTime(); ct != nil && ct.CheckValid() == nil {
		// Keyed by the observed address and reported host: clients behind one NAT count
		// separately, and one client counts once however often it checks out.
		s.d.clock.Witness(peer+" "+c.GetHost(), ct.AsTime())
	}
	now := s.d.now()
	ents, problem := s.d.entitlements()
	if problem != "" {
		return &leasev1.CheckoutResponse{Result: &leasev1.CheckoutResponse_Denial{Denial: &leasev1.Denial{
			Reason: leasev1.DenialReason_DENIAL_REASON_LICENSE_INACTIVE, Detail: problem}}}, nil
	}
	r := leases.Request{
		Product: req.GetProduct(), Feature: req.GetFeature(), Version: req.GetVersion(),
		Count: int(req.GetCount()), Nonce: req.GetClientNonce(),
		User: c.GetUser(), Host: c.GetHost(), PID: c.GetPid(), AppVersion: c.GetAppVersion(),
		Peer: peer,
	}
	g, den, err := s.d.engine.Checkout(ctx, r, ents, now)
	if err != nil {
		return nil, engineError(err)
	}
	if den != nil {
		s.d.log.Debug("checkout denied", "feature", r.Feature, "user", r.User, "peer", r.Peer, "reason", den.Detail)
		return &leasev1.CheckoutResponse{Result: &leasev1.CheckoutResponse_Denial{Denial: denialProto(den)}}, nil
	}
	tok, err := s.d.token(g, now)
	if err != nil {
		// Don't leave a seat taken that the client never got a token for.
		_ = s.d.engine.Checkin(ctx, g.Lease.LeaseID, g.Lease.ClientNonce, now)
		return nil, err
	}
	s.d.log.Debug("lease granted", "lease_id", g.Lease.LeaseID, "feature", r.Feature, "count", g.Lease.Count,
		"user", r.User, "host", r.Host, "peer", r.Peer, "expires_at", g.Lease.ExpiresAt)
	return &leasev1.CheckoutResponse{Result: &leasev1.CheckoutResponse_LeaseToken{LeaseToken: tok}}, nil
}

func (s *leaseService) Heartbeat(ctx context.Context, req *leasev1.HeartbeatRequest) (*leasev1.HeartbeatResponse, error) {
	if req.GetLeaseId() == "" {
		return nil, invalid("lease_id is required")
	}
	if _, err := s.d.signingSession(); err != nil {
		return nil, err
	}
	now := s.d.now()
	ents, problem := s.d.entitlements()
	if problem != "" {
		// Keep the lease: the problem may clear before it expires.
		return &leasev1.HeartbeatResponse{Result: &leasev1.HeartbeatResponse_Denial{Denial: &leasev1.Denial{
			Reason: leasev1.DenialReason_DENIAL_REASON_LICENSE_INACTIVE, Detail: problem}}}, nil
	}
	g, den, err := s.d.engine.Heartbeat(ctx, req.GetLeaseId(), req.GetClientNonce(), ents, now)
	if err != nil {
		return nil, engineError(err)
	}
	if den != nil {
		s.d.log.Debug("renewal denied", "lease_id", req.GetLeaseId(), "reason", den.Detail)
		return &leasev1.HeartbeatResponse{Result: &leasev1.HeartbeatResponse_Denial{Denial: denialProto(den)}}, nil
	}
	tok, err := s.d.token(g, now)
	if err != nil {
		return nil, err // the lease stays; the client retries
	}
	return &leasev1.HeartbeatResponse{Result: &leasev1.HeartbeatResponse_LeaseToken{LeaseToken: tok}}, nil
}

func (s *leaseService) Checkin(ctx context.Context, req *leasev1.CheckinRequest) (*leasev1.CheckinResponse, error) {
	if req.GetLeaseId() == "" {
		return nil, invalid("lease_id is required")
	}
	if err := s.d.engine.Checkin(ctx, req.GetLeaseId(), req.GetClientNonce(), s.d.now()); err != nil {
		return nil, engineError(err)
	}
	s.d.log.Debug("lease checked in", "lease_id", req.GetLeaseId())
	return &leasev1.CheckinResponse{}, nil
}

// Public and Sign make a session a crypto.Signer for its session key.
func (s *activeSession) Public() crypto.PublicKey { return s.pub }

// Sign implements crypto.Signer (Ed25519: msg is the message itself, not a digest).
func (s *activeSession) Sign(_ io.Reader, msg []byte, _ crypto.SignerOpts) ([]byte, error) {
	return s.sign(msg)
}

var _ crypto.Signer = (*activeSession)(nil)
