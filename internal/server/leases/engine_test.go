// SPDX-License-Identifier: Apache-2.0

package leases

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mimirsoft/leasehold/internal/server/store"
	"github.com/mimirsoft/leasehold/pkg/license"
)

var t0 = time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)

const ttl = 5 * time.Minute

func lic(id string, features ...license.Feature) *license.License {
	return &license.License{LicenseID: id, Vendor: "acme", Product: "solver", Features: features}
}

func ents(ls ...*license.License) []Entitlement {
	var out []Entitlement
	for _, l := range ls {
		out = append(out, Entitlement{License: l})
	}
	return out
}

func at(t time.Time) *license.Time { v := license.NewTime(t); return &v }

type fixture struct {
	t    *testing.T
	path string
	st   *store.Store
	e    *Engine
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, path: filepath.Join(t.TempDir(), "leasehold.db")}
	f.reopen()
	return f
}

// reopen simulates a daemon restart: a new engine over the same database file.
func (f *fixture) reopen() {
	f.t.Helper()
	if f.st != nil {
		_ = f.st.Close()
	}
	st, err := store.Open(context.Background(), f.path)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = st.Close() })
	e, err := New(context.Background(), st, Config{TTL: ttl, Heartbeat: time.Minute})
	if err != nil {
		f.t.Fatal(err)
	}
	f.st, f.e = st, e
}

func req(feature, user, peer string) Request {
	return Request{Product: "solver", Feature: feature, Nonce: []byte("nonce-" + user + "-0123456789"),
		User: user, Host: user + "-pc", Peer: peer}
}

func (f *fixture) checkout(r Request, es []Entitlement, now time.Time) (*Grant, *Denial) {
	f.t.Helper()
	g, d, err := f.e.Checkout(context.Background(), r, es, now)
	if err != nil {
		f.t.Fatal(err)
	}
	return g, d
}

func (f *fixture) mustGrant(r Request, es []Entitlement, now time.Time) *Grant {
	f.t.Helper()
	g, d := f.checkout(r, es, now)
	if d != nil {
		f.t.Fatalf("checkout %s/%s denied: %+v", r.Feature, r.User, d)
	}
	return g
}

func (f *fixture) mustDeny(r Request, es []Entitlement, now time.Time, want Reason) *Denial {
	f.t.Helper()
	g, d := f.checkout(r, es, now)
	if d == nil || d.Reason != want {
		f.t.Fatalf("checkout %s/%s = grant %v, denial %+v; want reason %d", r.Feature, r.User, g != nil, d, want)
	}
	return d
}

func (f *fixture) heartbeat(g *Grant, es []Entitlement, now time.Time) (*Grant, *Denial) {
	f.t.Helper()
	ng, d, err := f.e.Heartbeat(context.Background(), g.Lease.LeaseID, g.Lease.ClientNonce, es, now)
	if err != nil {
		f.t.Fatal(err)
	}
	return ng, d
}

func TestSeatLimitAndCheckin(t *testing.T) {
	f := newFixture(t)
	es := ents(lic("L1", license.Feature{Name: "pro", Count: 2, Attributes: map[string]string{"max_cores": "64"}}))
	a := f.mustGrant(req("pro", "alice", "10.0.0.1"), es, t0)
	f.mustGrant(req("pro", "bob", "10.0.0.2"), es, t0.Add(time.Second))
	d := f.mustDeny(req("pro", "carol", "10.0.0.3"), es, t0.Add(2*time.Second), AllSeatsInUse)
	if len(d.Holders) != 2 || d.Holders[0].User != "alice" || d.Holders[0].Host != "alice-pc" || !strings.Contains(d.Detail, "2 of 2") {
		t.Errorf("denial: %+v", d)
	}
	if a.Lease.LicenseID != "L1" || a.Attributes["max_cores"] != "64" || a.Heartbeat != time.Minute ||
		!a.Lease.ExpiresAt.Equal(t0.Add(ttl)) {
		t.Errorf("grant: %+v", a)
	}
	if err := f.e.Checkin(context.Background(), a.Lease.LeaseID, []byte("wrong"), t0); !errors.Is(err, ErrNonceMismatch) {
		t.Errorf("checkin with the wrong nonce: %v", err)
	}
	if err := f.e.Checkin(context.Background(), a.Lease.LeaseID, a.Lease.ClientNonce, t0); err != nil {
		t.Fatal(err)
	}
	if err := f.e.Checkin(context.Background(), a.Lease.LeaseID, a.Lease.ClientNonce, t0); err != nil {
		t.Errorf("repeated checkin: %v", err)
	}
	f.mustGrant(req("pro", "carol", "10.0.0.3"), es, t0.Add(3*time.Second))
}

func TestMultiSeatCheckout(t *testing.T) {
	f := newFixture(t)
	es := ents(lic("L1", license.Feature{Name: "pro", Count: 3}))
	r := req("pro", "alice", "10.0.0.1")
	r.Count = 4
	if d := f.mustDeny(r, es, t0, AllSeatsInUse); !strings.Contains(d.Detail, "4 requested") {
		t.Errorf("detail %q", d.Detail)
	}
	r.Count = 2
	f.mustGrant(r, es, t0)
	f.mustDeny(r, es, t0, AllSeatsInUse)
	r.Count = 0 // treated as 1
	if g := f.mustGrant(r, es, t0); g.Lease.Count != 1 {
		t.Errorf("count 0 granted %d seats", g.Lease.Count)
	}
}

func TestExpiryFreesSeat(t *testing.T) {
	f := newFixture(t)
	es := ents(lic("L1", license.Feature{Name: "pro", Count: 1}))
	a := f.mustGrant(req("pro", "alice", "10.0.0.1"), es, t0)
	// Heartbeats keep it alive well past one TTL.
	for i := 1; i <= 10; i++ {
		ng, d := f.heartbeat(a, es, t0.Add(time.Duration(i)*time.Minute))
		if d != nil {
			t.Fatalf("heartbeat %d: %+v", i, d)
		}
		a = ng
	}
	if !a.Lease.ExpiresAt.Equal(t0.Add(10*time.Minute + ttl)) {
		t.Errorf("renewed expiry %v", a.Lease.ExpiresAt)
	}
	// The client is killed: no more heartbeats. The seat is busy until the TTL passes.
	last := t0.Add(10 * time.Minute)
	f.mustDeny(req("pro", "bob", "10.0.0.2"), es, last.Add(ttl-time.Second), AllSeatsInUse)
	f.mustGrant(req("pro", "bob", "10.0.0.2"), es, last.Add(ttl))
	// The dead client's late heartbeat is refused rather than double-booking the seat.
	if _, d := f.heartbeat(a, es, last.Add(ttl+time.Second)); d == nil || d.Reason != LeaseExpired {
		t.Errorf("late heartbeat: %+v", d)
	}
	// Sweeping removes it from the database.
	swept, err := f.e.Sweep(context.Background(), last.Add(ttl+time.Second))
	if err != nil || len(swept) != 0 { // the late heartbeat already deleted it
		t.Errorf("sweep = %v, %v", swept, err)
	}
	stored, _ := f.st.Leases(context.Background())
	if len(stored) != 1 || stored[0].ClientUser != "bob" {
		t.Errorf("stored leases after expiry: %+v", stored)
	}
}

func TestSweep(t *testing.T) {
	f := newFixture(t)
	es := ents(lic("L1", license.Feature{Name: "pro", Count: 5}))
	f.mustGrant(req("pro", "alice", "10.0.0.1"), es, t0)
	f.mustGrant(req("pro", "bob", "10.0.0.2"), es, t0.Add(time.Minute))
	swept, err := f.e.Sweep(context.Background(), t0.Add(ttl))
	if err != nil || len(swept) != 1 || swept[0].ClientUser != "alice" {
		t.Fatalf("sweep = %+v, %v", swept, err)
	}
	if live := f.e.Live(t0.Add(ttl)); len(live) != 1 || live[0].ClientUser != "bob" {
		t.Errorf("live after sweep: %+v", live)
	}
}

func TestRestartKeepsSeats(t *testing.T) {
	f := newFixture(t)
	es := ents(lic("L1", license.Feature{Name: "pro", Count: 2}))
	a := f.mustGrant(req("pro", "alice", "10.0.0.1"), es, t0)
	f.mustGrant(req("pro", "bob", "10.0.0.2"), es, t0)
	f.reopen()
	// Seats are still held: no double grant after the restart...
	f.mustDeny(req("pro", "carol", "10.0.0.3"), es, t0.Add(time.Minute), AllSeatsInUse)
	// ...and the holders keep renewing with their lease ids and nonces.
	ng, d := f.heartbeat(a, es, t0.Add(time.Minute))
	if d != nil {
		t.Fatalf("heartbeat after restart: %+v", d)
	}
	f.reopen()
	live := f.e.Live(t0.Add(time.Minute))
	renewed := false
	for _, l := range live {
		renewed = renewed || (l.LeaseID == a.Lease.LeaseID && l.ExpiresAt.Equal(ng.Lease.ExpiresAt))
	}
	if len(live) != 2 || !renewed {
		t.Errorf("renewal not persisted: %+v", live)
	}
}

func TestDupGroups(t *testing.T) {
	cases := []struct {
		group string
		// requests as user@peer; want the seats used after each
		reqs []string
		want []int
	}{
		{"", []string{"alice@1", "alice@1"}, []int{1, 2}},
		{license.DupGroupNone, []string{"alice@1", "alice@1"}, []int{1, 2}},
		{license.DupGroupUser, []string{"alice@1", "alice@2", "bob@1"}, []int{1, 1, 2}},
		{license.DupGroupHost, []string{"alice@1", "bob@1", "alice@2"}, []int{1, 1, 2}},
		{license.DupGroupUserHost, []string{"alice@1", "alice@1", "alice@2", "bob@1"}, []int{1, 1, 2, 3}},
		// Grouping never applies to an empty identity.
		{license.DupGroupUser, []string{"@1", "@1"}, []int{1, 2}},
		{license.DupGroupHost, []string{"alice@", "alice@"}, []int{1, 2}},
	}
	for _, c := range cases {
		t.Run(fmt.Sprintf("%s/%s", c.group, strings.Join(c.reqs, ",")), func(t *testing.T) {
			f := newFixture(t)
			es := ents(lic("L1", license.Feature{Name: "pro", Count: 10, DupGroup: c.group}))
			for i, s := range c.reqs {
				user, peer, _ := strings.Cut(s, "@")
				if peer != "" {
					peer = "10.0.0." + peer
				}
				f.mustGrant(req("pro", user, peer), es, t0)
				if got := seatsUsed(f.e, t0); got != c.want[i] {
					t.Fatalf("after %s: %d seats used, want %d", s, got, c.want[i])
				}
			}
		})
	}
}

func seatsUsed(e *Engine, now time.Time) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for _, g := range e.groups("solver", "pro", now) {
		n += g.seats
	}
	return n
}

func TestDupGroupSharesSeatAtLimit(t *testing.T) {
	f := newFixture(t)
	es := ents(lic("L1", license.Feature{Name: "pro", Count: 1, DupGroup: license.DupGroupUserHost}))
	a := f.mustGrant(req("pro", "alice", "10.0.0.1"), es, t0)
	b := f.mustGrant(req("pro", "alice", "10.0.0.1"), es, t0) // second window: same seat
	f.mustDeny(req("pro", "alice", "10.0.0.2"), es, t0, AllSeatsInUse)
	// The seat stays taken until every window has gone.
	if err := f.e.Checkin(context.Background(), a.Lease.LeaseID, a.Lease.ClientNonce, t0); err != nil {
		t.Fatal(err)
	}
	f.mustDeny(req("pro", "bob", "10.0.0.3"), es, t0, AllSeatsInUse)
	if err := f.e.Checkin(context.Background(), b.Lease.LeaseID, b.Lease.ClientNonce, t0); err != nil {
		t.Fatal(err)
	}
	f.mustGrant(req("pro", "bob", "10.0.0.3"), es, t0)
}

func TestPoolAcrossLicenses(t *testing.T) {
	f := newFixture(t)
	l1 := lic("L1", license.Feature{Name: "pro", Count: 1, Attributes: map[string]string{"edition": "old"}})
	l1.NotAfter = at(t0.Add(3 * time.Minute))
	l2 := lic("L2", license.Feature{Name: "pro", Count: 2, Attributes: map[string]string{"edition": "new"}})
	l2.NotAfter = at(t0.Add(30 * 24 * time.Hour))
	es := ents(l1, l2)
	var gs []*Grant
	for i, u := range []string{"a", "b", "c"} {
		g := f.mustGrant(req("pro", u, "10.0.0.1"), es, t0.Add(time.Duration(i)*time.Millisecond))
		// Every lease is granted by the license valid longest.
		if g.Lease.LicenseID != "L2" || g.Attributes["edition"] != "new" {
			t.Errorf("granted by %s %v", g.Lease.LicenseID, g.Attributes)
		}
		gs = append(gs, g)
	}
	f.mustDeny(req("pro", "d", "10.0.0.1"), es, t0, AllSeatsInUse)
	// L1 expires: the pool shrinks to 2, and the newest seat loses its renewal.
	later := t0.Add(4 * time.Minute) // within the leases' TTL
	for i, g := range gs {
		_, d := f.heartbeat(g, es, later)
		if i < 2 && d != nil {
			t.Errorf("lease %d lost after pool shrank: %+v", i, d)
		}
		if i == 2 && (d == nil || d.Reason != AllSeatsInUse) {
			t.Errorf("newest lease kept after pool shrank: %+v", d)
		}
	}
}

func TestUnlimited(t *testing.T) {
	f := newFixture(t)
	es := ents(lic("L1", license.Feature{Name: "viewer", Count: 0}))
	for i := range 50 {
		f.mustGrant(req("viewer", fmt.Sprint("u", i), "10.0.0.1"), es, t0)
	}
	f.e.cfg.MaxLeases = 50
	if _, _, err := f.e.Checkout(context.Background(), req("viewer", "x", "10.0.0.1"), es, t0); !errors.Is(err, ErrTooManyLeases) {
		t.Errorf("past MaxLeases: %v", err)
	}
}

func TestDenials(t *testing.T) {
	f := newFixture(t)
	exp := lic("L-exp", license.Feature{Name: "old", Count: 5})
	exp.NotAfter = at(t0.Add(-time.Hour))
	featExp := lic("L-fexp", license.Feature{Name: "trial", Count: 5, NotAfter: at(t0.Add(-time.Minute))})
	ver := lic("L-ver", license.Feature{Name: "pro", Count: 5, VersionMax: "2027.03"})
	inactive := lic("L-host", license.Feature{Name: "host-bound", Count: 5})
	es := append(ents(exp, featExp, ver), Entitlement{License: inactive, Inactive: "host fingerprint does not match"})

	f.mustDeny(req("nope", "a", ""), es, t0, NoSuchFeature)
	f.mustDeny(req("old", "a", ""), es, t0, Expired)
	f.mustDeny(req("trial", "a", ""), es, t0, Expired)
	if d := f.mustDeny(req("host-bound", "a", ""), es, t0, LicenseInactive); !strings.Contains(d.Detail, "fingerprint") {
		t.Errorf("inactive detail %q", d.Detail)
	}
	r := req("pro", "a", "")
	r.Version = "2027.04"
	if d := f.mustDeny(r, es, t0, VersionNotCovered); !strings.Contains(d.Detail, "2027.03") {
		t.Errorf("version detail %q", d.Detail)
	}
	r.Version = "2027.3.0"
	f.mustGrant(r, es, t0)
	r.Version = ""
	f.mustGrant(r, es, t0) // no version: no check
	other := req("pro", "a", "")
	other.Product = "other"
	f.mustDeny(other, es, t0, NoSuchFeature)
}

func TestExpiryCappedByLicenseAndTTL(t *testing.T) {
	f := newFixture(t)
	l := lic("L1", license.Feature{Name: "pro", Count: 5, MaxLeaseTTL: 120})
	l.NotAfter = at(t0.Add(10 * time.Minute))
	es := ents(l)
	g := f.mustGrant(req("pro", "a", ""), es, t0.Add(500*time.Millisecond))
	if !g.Lease.ExpiresAt.Equal(t0.Add(2*time.Minute)) || g.Heartbeat != time.Minute {
		t.Errorf("max_lease_ttl: expires %v, heartbeat %v", g.Lease.ExpiresAt, g.Heartbeat)
	}
	g = f.mustGrant(req("pro", "b", ""), es, t0.Add(9*time.Minute))
	if !g.Lease.ExpiresAt.Equal(t0.Add(10 * time.Minute)) {
		t.Errorf("license expiry cap: %v", g.Lease.ExpiresAt)
	}
	// The license has expired by the next heartbeat.
	if _, d := f.heartbeat(g, es, t0.Add(10*time.Minute+time.Second)); d == nil || d.Reason != LeaseExpired {
		t.Errorf("heartbeat after license expiry: %+v", d)
	}
}

func TestRenewalEndsWhenLicenseGoesInactive(t *testing.T) {
	f := newFixture(t)
	l := lic("L1", license.Feature{Name: "pro", Count: 5})
	g := f.mustGrant(req("pro", "a", ""), ents(l), t0)
	moved := []Entitlement{{License: l, Inactive: "host fingerprint does not match"}}
	if _, d := f.heartbeat(g, moved, t0.Add(time.Minute)); d == nil || d.Reason != LicenseInactive {
		t.Fatalf("heartbeat on an inactive license: %+v", d)
	}
	if len(f.e.Live(t0.Add(time.Minute))) != 0 {
		t.Error("lease kept after its license went inactive")
	}
}

func TestRevoke(t *testing.T) {
	f := newFixture(t)
	es := ents(lic("L1", license.Feature{Name: "pro", Count: 1}))
	a := f.mustGrant(req("pro", "alice", ""), es, t0)
	if err := f.e.Revoke(context.Background(), a.Lease.LeaseID, t0.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	// The seat is free at once, even across a restart.
	f.reopen()
	f.mustGrant(req("pro", "bob", ""), es, t0.Add(2*time.Second))
	if _, d := f.heartbeat(a, es, t0.Add(time.Minute)); d == nil || d.Reason != Revoked {
		t.Errorf("heartbeat after revoke: %+v", d)
	}
	if err := f.e.Revoke(context.Background(), a.Lease.LeaseID, t0.Add(time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Errorf("revoking twice: %v", err)
	}
}

func TestHeartbeatErrors(t *testing.T) {
	f := newFixture(t)
	es := ents(lic("L1", license.Feature{Name: "pro", Count: 1}))
	a := f.mustGrant(req("pro", "alice", ""), es, t0)
	if _, _, err := f.e.Heartbeat(context.Background(), a.Lease.LeaseID, []byte("stolen id, wrong nonce"), es, t0); !errors.Is(err, ErrNonceMismatch) {
		t.Errorf("heartbeat with the wrong nonce: %v", err)
	}
	if _, d, err := f.e.Heartbeat(context.Background(), "01UNKNOWN", nil, es, t0); err != nil || d == nil || d.Reason != LeaseExpired {
		t.Errorf("unknown lease: %+v, %v", d, err)
	}
}

// TestChainRecordsSeatChanges checks which operations append to the event chain, and
// that tokens get the position they should report.
func TestChainRecordsSeatChanges(t *testing.T) {
	f := newFixture(t)
	es := ents(lic("L1", license.Feature{Name: "pro", Count: 3}))
	ctx := context.Background()
	start := f.st.Head().Seq

	a := f.mustGrant(req("pro", "alice", "10.0.0.1"), es, t0)
	if a.Chain.Seq != start+1 || a.Chain != f.st.Head() {
		t.Fatalf("grant at %d, head %d; want %d", a.Chain.Seq, f.st.Head().Seq, start+1)
	}
	b := f.mustGrant(req("pro", "bob", "10.0.0.2"), es, t0.Add(time.Millisecond))
	c := f.mustGrant(req("pro", "carol", "10.0.0.3"), es, t0.Add(2*time.Millisecond))

	// Renewals report the current head without appending.
	ra, d := f.heartbeat(a, es, t0.Add(time.Minute))
	if d != nil || ra.Chain != c.Chain || f.st.Head() != c.Chain {
		t.Fatalf("renewal chain %+v (denial %+v), want %+v unchanged", ra.Chain, d, c.Chain)
	}
	// A denied checkout records nothing.
	f.mustDeny(req("pro", "dave", "10.0.0.4"), es, t0.Add(time.Minute), AllSeatsInUse)
	if f.st.Head() != c.Chain {
		t.Fatal("a denial was recorded")
	}

	if err := f.e.Checkin(ctx, a.Lease.LeaseID, a.Lease.ClientNonce, t0.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := f.e.Checkin(ctx, a.Lease.LeaseID, a.Lease.ClientNonce, t0.Add(2*time.Minute)); err != nil {
		t.Fatal(err) // repeated checkin: no second event
	}
	if err := f.e.Revoke(ctx, b.Lease.LeaseID, t0.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.e.Sweep(ctx, t0.Add(time.Hour)); err != nil { // b and c expire together
		t.Fatal(err)
	}
	evs, err := f.st.Events(ctx, start, 100, "lease.")
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, e := range evs {
		kinds = append(kinds, e.Kind)
	}
	want := "lease.grant lease.grant lease.grant lease.checkin lease.revoke lease.expire"
	if got := strings.Join(kinds, " "); got != want {
		t.Errorf("events %q, want %q", got, want)
	}
	if !strings.Contains(string(evs[5].Body), b.Lease.LeaseID) || !strings.Contains(string(evs[5].Body), c.Lease.LeaseID) {
		t.Errorf("expiry event %s doesn't name both leases", evs[5].Body)
	}

	// The chain survives a restart and still verifies.
	head := f.st.Head()
	f.reopen()
	if f.st.Head() != head {
		t.Errorf("head after restart %+v, want %+v", f.st.Head(), head)
	}
	if pos, err := f.st.VerifyChain(ctx); err != nil || pos != head {
		t.Errorf("VerifyChain = %+v, %v; want %+v", pos, err, head)
	}
}
