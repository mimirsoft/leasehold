// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"os/user"
	"sync"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	leasev1 "github.com/mimirsoft/leasehold/gen/leasehold/v1alpha"
	"github.com/mimirsoft/leasehold/pkg/lease"
)

const (
	nonceSize = 32
	// releaseTimeout bounds Release's checkin; the seat frees at expiry anyway.
	releaseTimeout = 5 * time.Second
	// minRetry is the shortest wait between failed renewals.
	minRetry = time.Second
)

// retryFraction of the heartbeat interval is the wait after a failed renewal: with the
// default 60 s interval and 5 min TTL, about 30 tries before the lease lapses.
const retryFraction = 6

// Client checks out leases for one product of one vendor (design §11.1). It is safe for
// concurrent use.
type Client struct {
	cfg   Config
	log   *slog.Logger
	state stateCache
	now   func() time.Time

	mu      sync.Mutex
	servers []string // discovered servers, once found
	source  string
	conns   map[string]*Conn
	leases  map[*Lease]struct{}
	closed  bool
}

// New checks the configuration. It doesn't touch the network: servers are found and
// verified by the first Checkout.
func New(cfg Config) (*Client, error) {
	if _, err := newVerifier(cfg); err != nil {
		return nil, err
	}
	if cfg.Product == "" {
		return nil, errors.New("leasehold: Config.Product is required")
	}
	if cfg.User == "" {
		if u, err := user.Current(); err == nil {
			cfg.User = u.Username
		} else {
			cfg.User = os.Getenv("USER")
		}
	}
	if cfg.Host == "" {
		cfg.Host, _ = os.Hostname()
	}
	c := &Client{cfg: cfg, log: cfg.Logger, state: stateCache{dir: stateDir(cfg)}, now: cfg.Now,
		conns: map[string]*Conn{}, leases: map[*Lease]struct{}{}}
	if c.log == nil {
		c.log = slog.New(slog.DiscardHandler)
	}
	if c.now == nil {
		c.now = time.Now
	}
	return c, nil
}

// CheckoutOption modifies a checkout.
type CheckoutOption func(*leasev1.CheckoutRequest)

// WithCount asks for n seats instead of one.
func WithCount(n uint32) CheckoutOption {
	return func(r *leasev1.CheckoutRequest) { r.Count = n }
}

// Checkout takes seats of a feature. It tries the servers in order and returns the
// first grant. If every server refuses, the error is the first refusal (a *DeniedError,
// matching ErrAllSeatsInUse and the like); if none can be used, it wraps ErrNoServer.
// The lease renews itself until Release; watch Lost for the case where it can't.
func (c *Client) Checkout(ctx context.Context, feature string, opts ...CheckoutOption) (*Lease, error) {
	servers, source, err := c.discover(ctx)
	if err != nil {
		return nil, err
	}
	if len(servers) == 0 {
		return nil, fmt.Errorf("%w: none configured (set Config.Servers, $%s or $LEASEHOLD_SERVER, server lines in %s, or a DNS SRV record %s)",
			ErrNoServer, envName(c.cfg.Vendor), clientConfPath(c.cfg.Vendor), "_leasehold-"+c.cfg.Vendor+"._tcp")
	}
	var denied *DeniedError
	var errs []error
	for _, addr := range servers {
		l, err := c.checkoutFrom(ctx, addr, feature, opts)
		if err == nil {
			return l, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var d *DeniedError
		if errors.As(err, &d) {
			if denied == nil {
				denied = d
			}
			continue
		}
		c.log.Debug("license server unusable", "server", addr, "err", err)
		errs = append(errs, err)
	}
	if denied != nil {
		return nil, denied
	}
	return nil, fmt.Errorf("%w (servers from %s): %w", ErrNoServer, source, errors.Join(errs...))
}

func (c *Client) discover(ctx context.Context) ([]string, string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, "", errors.New("leasehold: client is closed")
	}
	if c.servers != nil {
		return c.servers, c.source, nil
	}
	servers, source, err := discover(ctx, c.cfg)
	if err != nil {
		return nil, source, err
	}
	if len(servers) > 0 { // nothing found is retried next time
		c.servers, c.source = servers, source
	}
	return servers, source, nil
}

// conn returns the verified connection to addr, dialing it if needed.
func (c *Client) conn(ctx context.Context, addr string) (*Conn, error) {
	c.mu.Lock()
	conn := c.conns[addr]
	c.mu.Unlock()
	if conn != nil {
		return conn, nil
	}
	conn, err := Dial(ctx, addr, c.cfg)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if existing := c.conns[addr]; existing != nil { // another checkout won the race
		conn.Close()
		return existing, nil
	}
	if c.closed {
		conn.Close()
		return nil, errors.New("leasehold: client is closed")
	}
	c.conns[addr] = conn
	return conn, nil
}

func (c *Client) checkoutFrom(ctx context.Context, addr, feature string, opts []CheckoutOption) (*Lease, error) {
	conn, err := c.conn(ctx, addr)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	instance := conn.Server().InstanceKey.ID()
	req := &leasev1.CheckoutRequest{
		Vendor: c.cfg.Vendor, Product: c.cfg.Product, Feature: feature, Version: c.cfg.ProductVersion,
		ClientNonce: nonce, ClientTime: timestamppb.New(c.now()),
		Client: &leasev1.ClientInfo{User: c.cfg.User, Host: c.cfg.Host, Pid: uint32(os.Getpid()), AppVersion: c.cfg.AppVersion}, //nolint:gosec // pids fit
	}
	req.LastToken, req.LastSessionCertificate = c.state.load(instance)
	for _, o := range opts {
		o(req)
	}
	resp, err := conn.LeaseService().Checkout(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("leasehold: checkout from %s: %w", addr, err)
	}
	if d := resp.GetDenial(); d != nil {
		return nil, deniedError(d, addr)
	}
	want := Expect{Product: c.cfg.Product, Feature: feature, Nonce: nonce}
	g, err := conn.VerifyToken(ctx, resp.GetLeaseToken(), want)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", addr, err)
	}
	c.saveEvidence(conn, g)

	l := &Lease{c: c, conn: conn, addr: addr, want: want, stop: make(chan struct{}), done: make(chan struct{}), lost: make(chan struct{})}
	l.set(g, conn.Server().ClockOffset)
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = l.checkin()
		return nil, errors.New("leasehold: client is closed")
	}
	c.leases[l] = struct{}{}
	c.mu.Unlock()
	go l.run()
	return l, nil
}

func (c *Client) saveEvidence(conn *Conn, g *Grant) {
	if err := c.state.save(conn.Server().InstanceKey.ID(), g.Doc, g.Certificate); err != nil {
		c.log.Warn("could not save the lease token for later checkouts", "dir", c.state.dir, "err", err)
	}
}

// Close releases every lease still held and closes the connections.
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	leases := make([]*Lease, 0, len(c.leases))
	for l := range c.leases {
		leases = append(leases, l)
	}
	c.mu.Unlock()
	var errs []error
	for _, l := range leases {
		errs = append(errs, l.Release())
	}
	c.mu.Lock()
	for _, conn := range c.conns {
		conn.Close()
	}
	c.mu.Unlock()
	return errors.Join(errs...)
}

// Lease is a granted checkout. It renews itself in the background at the interval the
// server sets. If renewals fail, it keeps trying, and the application stays licensed
// until the lease's expiry; only then (or at once, when the server says the lease is
// gone, as after a revocation) is Lost closed. What the application does then is its
// own decision (design §5.4).
type Lease struct {
	c    *Client
	conn *Conn
	addr string
	want Expect

	mu       sync.Mutex
	grant    *Grant
	deadline time.Time // local time at which the current token expires
	err      error     // why the lease was lost

	stop, done, lost chan struct{}
	stopOnce         sync.Once
	lostOnce         sync.Once
}

// set installs a verified token. Expiry is on the server's clock: the local deadline is
// as far away as the token's expiry is from the server's current time.
func (l *Lease) set(g *Grant, offset time.Duration) {
	left := g.Token.ExpiresAt.Sub(l.c.now().Add(offset))
	l.mu.Lock()
	defer l.mu.Unlock()
	l.grant, l.deadline = g, time.Now().Add(left)
}

// ID is the lease id.
func (l *Lease) ID() string { return l.token().LeaseID }

// Feature is the feature this lease is for.
func (l *Lease) Feature() string { return l.want.Feature }

// Count is the number of seats held.
func (l *Lease) Count() int { return l.token().Count }

// LicenseID is the license the seats come from.
func (l *Lease) LicenseID() string { return l.token().LicenseID }

// Attributes are the feature's attributes from the license (for example max_cores).
func (l *Lease) Attributes() map[string]string { return maps.Clone(l.token().Attributes) }

// ExpiresAt is when the current token expires, on the server's clock.
func (l *Lease) ExpiresAt() time.Time { return l.token().ExpiresAt.Time }

// Server is the address of the server holding the lease.
func (l *Lease) Server() string { return l.addr }

// Token is the current verified lease token.
func (l *Lease) Token() *lease.Token { return l.token() }

func (l *Lease) token() *lease.Token {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.grant.Token
}

// Lost is closed when the lease has lapsed or the server ended it. It is never closed
// by Release.
func (l *Lease) Lost() <-chan struct{} { return l.lost }

// Err returns nil while the lease is held, and after Lost an error wrapping
// ErrLeaseLost and the cause (for example ErrRevoked, or the last renewal failure).
func (l *Lease) Err() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.err
}

func (l *Lease) lose(cause error) {
	l.lostOnce.Do(func() {
		l.mu.Lock()
		l.err = fmt.Errorf("%w: %w", ErrLeaseLost, cause)
		l.mu.Unlock()
		l.c.log.Warn("lease lost", "lease_id", l.ID(), "feature", l.want.Feature, "server", l.addr, "err", cause)
		close(l.lost)
	})
}

// Release stops renewing and returns the seats. It is safe to call more than once; an
// error only means the server didn't hear of it, and the seats then free at expiry.
func (l *Lease) Release() error {
	var err error
	l.stopOnce.Do(func() {
		close(l.stop)
		<-l.done
		l.c.mu.Lock()
		delete(l.c.leases, l)
		l.c.mu.Unlock()
		select {
		case <-l.lost: // nothing left to return
		default:
			err = l.checkin()
		}
	})
	return err
}

func (l *Lease) checkin() error {
	ctx, cancel := context.WithTimeout(context.Background(), releaseTimeout)
	defer cancel()
	_, err := l.conn.LeaseService().Checkin(ctx, &leasev1.CheckinRequest{LeaseId: l.ID(), ClientNonce: l.want.Nonce})
	if err != nil {
		return fmt.Errorf("leasehold: checkin of lease %s at %s: %w", l.ID(), l.addr, err)
	}
	return nil
}

// run renews the lease until Release or loss.
func (l *Lease) run() {
	defer close(l.done)
	var lastErr error
	for {
		l.mu.Lock()
		interval := time.Duration(l.grant.Token.HeartbeatInterval) * time.Second
		deadline := l.deadline
		l.mu.Unlock()
		wait := interval
		if lastErr != nil {
			wait = max(interval/retryFraction, minRetry)
		}
		wait = min(wait, time.Until(deadline))
		t := time.NewTimer(wait)
		select {
		case <-l.stop:
			t.Stop()
			return
		case <-t.C:
		}
		if !time.Now().Before(deadline) {
			if lastErr == nil {
				lastErr = errors.New("not renewed before it expired")
			}
			l.lose(lastErr)
			return
		}
		err := l.renew(deadline)
		switch {
		case err == nil:
			lastErr = nil
		case errors.Is(err, ErrRevoked) || errors.Is(err, ErrLeaseExpired):
			l.lose(err) // the server has no such lease any more: retrying can't help
			return
		default:
			if lastErr == nil {
				l.c.log.Warn("lease renewal failed; retrying until it expires", "lease_id", l.ID(),
					"server", l.addr, "expires_in", time.Until(deadline).Round(time.Second), "err", err)
			}
			lastErr = err
		}
	}
}

// renew sends one heartbeat. It gives up at the lease's deadline, or on Release.
func (l *Lease) renew(deadline time.Time) error {
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	go func() {
		select {
		case <-l.stop:
			cancel()
		case <-ctx.Done():
		}
	}()
	resp, err := l.conn.LeaseService().Heartbeat(ctx, &leasev1.HeartbeatRequest{LeaseId: l.ID(), ClientNonce: l.want.Nonce})
	if err != nil {
		return fmt.Errorf("leasehold: renewal at %s: %w", l.addr, err)
	}
	if d := resp.GetDenial(); d != nil {
		return deniedError(d, l.addr)
	}
	g, err := l.conn.VerifyToken(ctx, resp.GetLeaseToken(), l.want)
	if err != nil {
		return err
	}
	if g.Token.LeaseID != l.ID() {
		return fmt.Errorf("%w: renewal returned lease %s for %s", ErrBadToken, g.Token.LeaseID, l.ID())
	}
	l.set(g, l.conn.Server().ClockOffset)
	l.c.saveEvidence(l.conn, g)
	return nil
}
