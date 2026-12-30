// SPDX-License-Identifier: Apache-2.0

// Package leases is the lease engine (docs/design/phase1-server.md §5.4–5.5): it
// counts seats, grants and renews leases, and expires the ones that stop heartbeating.
//
// Leases are kept in memory for counting and written through to SQLite before any
// reply: a grant or renewal the client heard about is on disk, so after a restart the
// same seats are held by the same leases, and nothing is granted twice.
//
// Seat pools: the counts of a product's feature add up across all licenses that can
// grant it right now (license spec §6). Each lease records the license that currently
// grants it: the eligible one that stays valid longest, so its token's attributes and
// expiry come from that license. If the pool shrinks below what's in use (a license
// expired, or a renewal reduced the count), the newest seats lose their next renewal.
//
// Every grant, checkin, revocation and expiry is recorded in the store's event chain in
// the same transaction (design §8.2). Renewals aren't: a renewed token carries the
// current head, which is enough for fork and rollback detection, and keeps heartbeats
// from growing the chain.
package leases

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mimirsoft/leasehold/internal/server/store"
	"github.com/mimirsoft/leasehold/internal/ulid"
	"github.com/mimirsoft/leasehold/pkg/license"
)

// Reason is why a request was denied. Denials are normal results, not errors.
type Reason int

// Denial reasons; they map one to one onto the protocol's DenialReason.
const (
	NoSuchFeature Reason = iota + 1
	AllSeatsInUse
	VersionNotCovered
	Expired
	LicenseInactive
	Revoked
	LeaseExpired
)

// Denial explains a refused checkout or renewal.
type Denial struct {
	Reason Reason
	Detail string
	// Holders lists current seat holders (AllSeatsInUse only), oldest first.
	Holders []Holder
}

// Holder is a current seat holder as shown to other users.
type Holder struct {
	User, Host string
	Since      time.Time
}

// Errors returned by the engine.
var (
	ErrNonceMismatch = errors.New("leases: client nonce does not match the lease")
	ErrNotFound      = errors.New("leases: no such lease")
	ErrTooManyLeases = errors.New("leases: too many active leases")
)

// maxHolders bounds the holders listed in a denial.
const maxHolders = 32

// Config sets lease timing and limits.
type Config struct {
	// TTL is how long a lease lasts without a heartbeat; a feature's max_lease_ttl can
	// shorten it.
	TTL time.Duration
	// Heartbeat is the renewal interval suggested to clients (at most TTL/2).
	Heartbeat time.Duration
	// MaxLeases bounds live leases, so a client can't fill the database through an
	// unlimited feature. Zero means DefaultMaxLeases.
	MaxLeases int
}

// DefaultMaxLeases is the default bound on live leases.
const DefaultMaxLeases = 100_000

// Entitlement is an installed, verified license as the engine sees it.
type Entitlement struct {
	License *license.License
	// Inactive is why the license can't grant seats apart from its time window (which
	// the engine checks itself on every request); empty if it can.
	Inactive string
}

// Request is a checkout request. User, Host, PID, and AppVersion are reported by the
// client and only shown to administrators; Peer is the source address the server
// observed (no port), which host grouping uses. An empty Peer disables host grouping.
type Request struct {
	Product, Feature, Version string
	Count                     int
	Nonce                     []byte
	User, Host                string
	PID                       uint32
	AppVersion                string
	Peer                      string
}

// Grant is a granted or renewed lease.
type Grant struct {
	Lease store.Lease
	// Attributes come from the granting license's feature entry.
	Attributes map[string]string
	// Heartbeat is when the client should renew.
	Heartbeat time.Duration
	// Chain is the event-chain position the token reports: after the grant event for a
	// checkout, the head at renewal time for a heartbeat.
	Chain store.Position
}

// Engine counts and grants seats. It's safe for concurrent use.
type Engine struct {
	cfg Config
	st  *store.Store

	mu     sync.Mutex
	leases map[string]*store.Lease
}

// New loads the stored leases.
func New(ctx context.Context, st *store.Store, cfg Config) (*Engine, error) {
	if cfg.TTL <= 0 || cfg.Heartbeat <= 0 {
		return nil, errors.New("leases: TTL and heartbeat interval are required")
	}
	if cfg.MaxLeases == 0 {
		cfg.MaxLeases = DefaultMaxLeases
	}
	stored, err := st.Leases(ctx)
	if err != nil {
		return nil, err
	}
	e := &Engine{cfg: cfg, st: st, leases: make(map[string]*store.Lease, len(stored))}
	for i := range stored {
		e.leases[stored[i].LeaseID] = &stored[i]
	}
	return e, nil
}

// pool is what the eligible licenses offer for one feature right now.
type pool struct {
	unlimited bool
	seats     int
	// The license that grants new leases and renewals: the one valid longest.
	license *license.License
	feature *license.Feature
	expiry  time.Time // zero: no expiry
}

// evaluatePool sums the feature's seats over the licenses that can grant it at now,
// or explains why none can.
func evaluatePool(ents []Entitlement, product, feature, version string, now time.Time) (*pool, *Denial) {
	var p *pool
	var inactive, expired, uncovered []string
	for _, e := range ents {
		l := e.License
		if l.Product != product {
			continue
		}
		lf, err := l.Feature(feature)
		if err != nil {
			continue
		}
		if e.Inactive != "" {
			inactive = append(inactive, fmt.Sprintf("license %s: %s", l.LicenseID, e.Inactive))
			continue
		}
		f, err := l.CheckFeature(feature, version, now)
		switch {
		case errors.Is(err, license.ErrVersionNotCovered):
			uncovered = append(uncovered, fmt.Sprintf("license %s covers %s up to %s", l.LicenseID, feature, lf.VersionMax))
			continue
		case err != nil:
			expired = append(expired, fmt.Sprintf("license %s: %v", l.LicenseID, err))
			continue
		}
		exp := effectiveExpiry(l, f)
		if p == nil {
			p = &pool{}
		}
		if f.Count == 0 {
			p.unlimited = true
		}
		p.seats += f.Count
		// Later licenses win ties: they're newer.
		if p.license == nil || laterOrEqual(exp, p.expiry) {
			p.license, p.feature, p.expiry = l, f, exp
		}
	}
	if p != nil {
		return p, nil
	}
	switch {
	case len(uncovered) > 0:
		return nil, &Denial{Reason: VersionNotCovered, Detail: fmt.Sprintf("version %s is not covered: %s", version, strings.Join(uncovered, "; "))}
	case len(expired) > 0:
		return nil, &Denial{Reason: Expired, Detail: strings.Join(expired, "; ")}
	case len(inactive) > 0:
		return nil, &Denial{Reason: LicenseInactive, Detail: strings.Join(inactive, "; ")}
	}
	return nil, &Denial{Reason: NoSuchFeature, Detail: fmt.Sprintf("no installed license for %s includes feature %q", product, feature)}
}

func effectiveExpiry(l *license.License, f *license.Feature) time.Time {
	var exp time.Time
	if l.NotAfter != nil {
		exp = l.NotAfter.Time
	}
	if f.NotAfter != nil && (exp.IsZero() || f.NotAfter.Before(exp)) {
		exp = f.NotAfter.Time
	}
	return exp
}

// laterOrEqual compares expiries where zero means never.
func laterOrEqual(a, b time.Time) bool {
	switch {
	case a.IsZero():
		return true
	case b.IsZero():
		return false
	}
	return !a.Before(b)
}

// group is a set of live leases sharing seats.
type group struct {
	key    string
	seats  int // the largest count among its leases
	since  time.Time
	leases []*store.Lease
}

func live(l *store.Lease, now time.Time) bool { return l.RevokedAt == nil && l.ExpiresAt.After(now) }

// groups returns the feature's seat groups, oldest first. Caller holds mu.
func (e *Engine) groups(product, feature string, now time.Time) []*group {
	byKey := map[string]*group{}
	var out []*group
	for _, l := range e.leases {
		if l.Product != product || l.Feature != feature || !live(l, now) {
			continue
		}
		g := byKey[l.SeatKey]
		if g == nil {
			g = &group{key: l.SeatKey, since: l.CreatedAt}
			byKey[l.SeatKey] = g
			out = append(out, g)
		}
		g.seats = max(g.seats, l.Count)
		if l.CreatedAt.Before(g.since) {
			g.since = l.CreatedAt
		}
		g.leases = append(g.leases, l)
	}
	for _, g := range out {
		slices.SortFunc(g.leases, func(a, b *store.Lease) int {
			if c := a.CreatedAt.Compare(b.CreatedAt); c != 0 {
				return c
			}
			return strings.Compare(a.LeaseID, b.LeaseID)
		})
	}
	slices.SortFunc(out, func(a, b *group) int {
		if c := a.since.Compare(b.since); c != 0 {
			return c
		}
		return strings.Compare(a.key, b.key) // same nanosecond: arbitrary but stable
	})
	return out
}

func holders(gs []*group) []Holder {
	var out []Holder
	for _, g := range gs {
		for _, l := range g.leases {
			if len(out) == maxHolders {
				return out
			}
			host := l.ClientHost
			if host == "" {
				host = l.PeerAddr
			}
			out = append(out, Holder{User: l.ClientUser, Host: host, Since: l.CreatedAt})
		}
	}
	slices.SortStableFunc(out, func(a, b Holder) int { return a.Since.Compare(b.Since) })
	return out
}

// seatKey decides which leases share seats (design §5.5). Grouping never applies to an
// empty identity: an anonymous client must not share seats with every other one.
func seatKey(dupGroup, leaseID string, r *Request) string {
	switch {
	case dupGroup == license.DupGroupUser && r.User != "":
		return "user:" + r.User
	case dupGroup == license.DupGroupHost && r.Peer != "":
		return "host:" + r.Peer
	case dupGroup == license.DupGroupUserHost && r.User != "" && r.Peer != "":
		return "user_host:" + r.Peer + "/" + r.User
	}
	return "lease:" + leaseID
}

// timing returns a lease's expiry and the heartbeat interval at now.
func (e *Engine) timing(p *pool, now time.Time) (time.Time, time.Duration) {
	ttl := e.cfg.TTL
	if m := time.Duration(p.feature.MaxLeaseTTL) * time.Second; m > 0 && m < ttl {
		ttl = m
	}
	hb := min(e.cfg.Heartbeat, ttl/2)
	hb = max(hb, time.Second)
	issued := now.Truncate(time.Second)
	exp := now.Add(ttl).Truncate(time.Second) // tokens carry whole seconds
	if !p.expiry.IsZero() && p.expiry.Before(exp) {
		exp = p.expiry
	}
	if !exp.After(issued) {
		exp = issued.Add(time.Second)
	}
	return exp, hb
}

// Checkout grants seats, or explains why not.
func (e *Engine) Checkout(ctx context.Context, r Request, ents []Entitlement, now time.Time) (*Grant, *Denial, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	p, den := evaluatePool(ents, r.Product, r.Feature, r.Version, now)
	if den != nil {
		return nil, den, nil
	}
	count := max(r.Count, 1)
	if e.liveCount(now) >= e.cfg.MaxLeases {
		return nil, nil, ErrTooManyLeases
	}
	id := ulid.New(now)
	key := seatKey(p.feature.DupGroup, id, &r)
	gs := e.groups(r.Product, r.Feature, now)
	used, extra := 0, count
	for _, g := range gs {
		used += g.seats
		if g.key == key {
			extra = max(0, count-g.seats)
		}
	}
	if !p.unlimited && used+extra > p.seats {
		detail := fmt.Sprintf("%d of %d seats of %s in use", used, p.seats, r.Feature)
		if count > 1 {
			detail += fmt.Sprintf("; %d requested", count)
		}
		return nil, &Denial{Reason: AllSeatsInUse, Detail: detail, Holders: holders(gs)}, nil
	}
	exp, hb := e.timing(p, now)
	l := &store.Lease{
		LeaseID: id, LicenseID: p.license.LicenseID, Product: r.Product, Feature: r.Feature,
		Count: count, SeatKey: key, ClientNonce: slices.Clone(r.Nonce),
		ClientUser: r.User, ClientHost: r.Host, ClientPID: r.PID, AppVersion: r.AppVersion,
		ProductVersion: r.Version, PeerAddr: r.Peer, CreatedAt: now, ExpiresAt: exp,
	}
	pos, err := e.st.InsertLease(ctx, l, store.Event{Kind: "lease.grant", At: now, Data: map[string]any{
		"lease_id": id, "license_id": l.LicenseID, "product": l.Product, "feature": l.Feature,
		"count": count, "user": l.ClientUser, "host": l.ClientHost, "peer": l.PeerAddr,
		"expires_at": exp.UTC().Format(time.RFC3339),
	}})
	if err != nil {
		return nil, nil, err
	}
	e.leases[id] = l
	return &Grant{Lease: *l, Attributes: p.feature.Attributes, Heartbeat: hb, Chain: pos}, nil, nil
}

// Heartbeat renews a lease. A renewal re-checks the licenses: a lease whose license
// expired or became inactive, or that no longer fits a shrunken pool, is ended.
func (e *Engine) Heartbeat(ctx context.Context, leaseID string, nonce []byte, ents []Entitlement, now time.Time) (*Grant, *Denial, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	l := e.leases[leaseID]
	if l == nil {
		return nil, &Denial{Reason: LeaseExpired, Detail: "unknown lease: it expired or was checked in; check out again"}, nil
	}
	if subtle.ConstantTimeCompare(l.ClientNonce, nonce) != 1 {
		return nil, nil, ErrNonceMismatch
	}
	end := func(d *Denial) (*Grant, *Denial, error) {
		if err := e.delete(ctx, leaseID, "lease.end", now, d.Detail); err != nil {
			return nil, nil, err
		}
		return nil, d, nil
	}
	switch {
	case l.RevokedAt != nil:
		return end(&Denial{Reason: Revoked, Detail: "revoked by an administrator at " + l.RevokedAt.UTC().Format(time.RFC3339)})
	case !l.ExpiresAt.After(now):
		return end(&Denial{Reason: LeaseExpired, Detail: "the lease expired at " + l.ExpiresAt.UTC().Format(time.RFC3339) + "; check out again"})
	}
	p, den := evaluatePool(ents, l.Product, l.Feature, l.ProductVersion, now)
	if den != nil {
		return end(den)
	}
	if !p.unlimited {
		used := 0
		for _, g := range e.groups(l.Product, l.Feature, now) {
			used += g.seats
			if g.key == l.SeatKey {
				break
			}
		}
		if used > p.seats {
			return end(&Denial{Reason: AllSeatsInUse, Detail: fmt.Sprintf(
				"the licensed seats of %s dropped to %d, fewer than are in use; the newest leases are ended first", l.Feature, p.seats)})
		}
	}
	exp, hb := e.timing(p, now)
	if err := e.st.RenewLease(ctx, leaseID, p.license.LicenseID, exp); err != nil {
		return nil, nil, err
	}
	l.LicenseID, l.ExpiresAt = p.license.LicenseID, exp
	return &Grant{Lease: *l, Attributes: p.feature.Attributes, Heartbeat: hb, Chain: e.st.Head()}, nil, nil
}

// Checkin ends a lease and frees its seats. Unknown leases are ignored, so a retried
// checkin succeeds.
func (e *Engine) Checkin(ctx context.Context, leaseID string, nonce []byte, now time.Time) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	l := e.leases[leaseID]
	if l == nil {
		return nil
	}
	if subtle.ConstantTimeCompare(l.ClientNonce, nonce) != 1 {
		return ErrNonceMismatch
	}
	return e.delete(ctx, leaseID, "lease.checkin", now, "")
}

// Revoke frees a lease's seats now. The client learns at its next heartbeat; until
// then it still holds a valid token, at most one TTL.
func (e *Engine) Revoke(ctx context.Context, leaseID string, now time.Time) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	l := e.leases[leaseID]
	if l == nil || !live(l, now) {
		return fmt.Errorf("%w: %s", ErrNotFound, leaseID)
	}
	if err := e.st.RevokeLease(ctx, leaseID, now, store.Event{Kind: "lease.revoke", At: now,
		Data: map[string]any{"lease_id": leaseID}}); err != nil {
		return err
	}
	t := now
	l.RevokedAt = &t
	return nil
}

// Sweep deletes leases past their expiry and returns them. Expired leases already
// don't count; sweeping keeps the table small and lets the daemon log lost clients.
func (e *Engine) Sweep(ctx context.Context, now time.Time) ([]store.Lease, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	var ids []string
	var out []store.Lease
	for id, l := range e.leases {
		if !l.ExpiresAt.After(now) {
			ids = append(ids, id)
			out = append(out, *l)
		}
	}
	slices.Sort(ids)
	if err := e.st.DeleteLeases(ctx, store.Event{Kind: "lease.expire", At: now,
		Data: map[string]any{"lease_ids": ids}}, ids...); err != nil {
		return nil, err
	}
	for _, id := range ids {
		delete(e.leases, id)
	}
	slices.SortFunc(out, func(a, b store.Lease) int { return a.ExpiresAt.Compare(b.ExpiresAt) })
	return out, nil
}

// Live returns the live leases (neither expired nor revoked), oldest first.
func (e *Engine) Live(now time.Time) []store.Lease {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []store.Lease
	for _, l := range e.leases {
		if live(l, now) {
			out = append(out, *l)
		}
	}
	slices.SortFunc(out, func(a, b store.Lease) int {
		if c := a.CreatedAt.Compare(b.CreatedAt); c != 0 {
			return c
		}
		return strings.Compare(a.LeaseID, b.LeaseID)
	})
	return out
}

func (e *Engine) liveCount(now time.Time) int {
	n := 0
	for _, l := range e.leases {
		if live(l, now) {
			n++
		}
	}
	return n
}

func (e *Engine) delete(ctx context.Context, leaseID, kind string, now time.Time, reason string) error {
	data := map[string]any{"lease_id": leaseID}
	if reason != "" {
		data["reason"] = reason
	}
	if err := e.st.DeleteLeases(ctx, store.Event{Kind: kind, At: now, Data: data}, leaseID); err != nil {
		return err
	}
	delete(e.leases, leaseID)
	return nil
}
