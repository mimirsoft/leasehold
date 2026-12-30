// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	adminv1 "github.com/mimirsoft/leasehold/gen/leasehold/admin/v1alpha"
	leasev1 "github.com/mimirsoft/leasehold/gen/leasehold/v1alpha"
	"github.com/mimirsoft/leasehold/internal/server/adminclient"
	"github.com/mimirsoft/leasehold/internal/server/store"
)

// clockEvents returns the kinds of the clock events in the chain, in order.
func clockEvents(t *testing.T, cfg string) []string {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(cfg, "leasehold.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close() //nolint:errcheck // read-only use
	evs, err := st.Events(context.Background(), 0, 1000, "clock.")
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, e := range evs {
		kinds = append(kinds, e.Kind)
	}
	return kinds
}

func checkoutResult(t *testing.T, socket string, req *leasev1.CheckoutRequest) *leasev1.CheckoutResponse {
	t.Helper()
	var p peer
	resp, err := leaseClient(clientAddr(t, socket), &p).Checkout(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func onlyLicense(t *testing.T, c interface {
	ListLicenses(context.Context, *adminv1.ListLicensesRequest) (*adminv1.ListLicensesResponse, error)
}) *adminv1.LicenseStatus {
	t.Helper()
	resp, err := c.ListLicenses(context.Background(), &adminv1.ListLicensesRequest{})
	if err != nil || len(resp.GetLicenses()) == 0 {
		t.Fatalf("ListLicenses: %v, %v", resp, err)
	}
	return resp.GetLicenses()[len(resp.GetLicenses())-1]
}

// TestClockSetBackAcrossRestart: stop the server, set the clock back two days, start
// it again. The licenses go inactive with CLOCK_TAMPERED until the clock is corrected.
func TestClockSetBackAcrossRestart(t *testing.T) {
	cfg := testConfig(t)
	clk := newTestClock(issueTime.Add(10 * 24 * time.Hour))
	opts := Options{Config: cfg, Host: fixtureHost(t, "x86-baremetal-nvme"), Now: clk.now}
	_, stop := startLicensed(t, opts)
	if resp := checkoutResult(t, cfg.AdminSocket, newClient("alice").checkout("viewer")); resp.GetDenial() != nil {
		t.Fatalf("before: %v", resp)
	}
	stop()

	clk.add(-48 * time.Hour)
	stop = startWith(t, opts)
	admin := adminclient.New(cfg.AdminSocket)
	st := status(t, admin)
	if !strings.HasPrefix(st.GetClockProblem(), "CLOCK_TAMPERED:") || !strings.Contains(st.GetClockProblem(), "48h0m0s behind this server's verified time") ||
		!st.GetVerifiedTime().AsTime().Equal(issueTime.Add(10*24*time.Hour)) || !st.GetSystemTime().AsTime().Equal(clk.now()) {
		t.Fatalf("status: problem %q, verified %v, system %v", st.GetClockProblem(), st.GetVerifiedTime().AsTime(), st.GetSystemTime().AsTime())
	}
	if l := onlyLicense(t, admin); l.GetActive() || !strings.HasPrefix(l.GetInactiveReason(), "CLOCK_TAMPERED:") {
		t.Errorf("license: %v", l)
	}
	resp := checkoutResult(t, cfg.AdminSocket, newClient("bob").checkout("viewer"))
	if den := resp.GetDenial(); den.GetReason() != leasev1.DenialReason_DENIAL_REASON_LICENSE_INACTIVE || !strings.Contains(den.GetDetail(), "CLOCK_TAMPERED") {
		t.Fatalf("checkout with the clock set back: %v", resp)
	}

	// Correcting the clock lifts it at the next evaluation.
	clk.add(48*time.Hour + time.Minute)
	if l := onlyLicense(t, admin); !l.GetActive() {
		t.Errorf("after correcting the clock: %v", l)
	}
	if p := status(t, admin).GetClockProblem(); p != "" {
		t.Errorf("clock problem after correction: %s", p)
	}
	if resp := checkoutResult(t, cfg.AdminSocket, newClient("bob").checkout("viewer")); resp.GetDenial() != nil {
		t.Errorf("checkout after correcting the clock: %v", resp)
	}
	stop()
	if got := strings.Join(clockEvents(t, cfg.DataDir), ","); got != "clock.tamper,clock.ok" {
		t.Errorf("clock events: %s", got)
	}
}

// TestClockSetBackWhileRunning: a small step back changes nothing (the server keeps
// its verified time); a step back beyond the tolerance makes the licenses inactive.
func TestClockSetBackWhileRunning(t *testing.T) {
	cfg := testConfig(t)
	t0 := issueTime.Add(time.Hour)
	clk := newTestClock(t0)
	opts := Options{Config: cfg, Host: fixtureHost(t, "x86-baremetal-nvme"), Now: clk.now}
	startLicensed(t, opts)
	admin := adminclient.New(cfg.AdminSocket)

	clk.add(-time.Hour)
	resp := checkoutResult(t, cfg.AdminSocket, newClient("alice").checkout("viewer"))
	if resp.GetDenial() != nil {
		t.Fatalf("checkout an hour back: %v", resp)
	}
	if tok := mustTokenField(t, resp.GetLeaseToken()); !tok.IssuedAt.Equal(t0) || !tok.ExpiresAt.Equal(t0.Add(5*time.Minute)) {
		t.Errorf("token times %v - %v: want the verified time, not the system clock", tok.IssuedAt, tok.ExpiresAt)
	}
	if l := onlyLicense(t, admin); !l.GetActive() {
		t.Errorf("an hour back: %v", l)
	}

	clk.add(-24 * time.Hour)
	if l := onlyLicense(t, admin); l.GetActive() || !strings.Contains(l.GetInactiveReason(), "25h0m0s behind") {
		t.Errorf("25 h back: %v", l)
	}
}

// TestClockReanchor: a clock once set far ahead leaves the verified time there. A newly
// issued license is the vendor's word on the real time and recovers it.
func TestClockReanchor(t *testing.T) {
	cfg := testConfig(t)
	clk := newTestClock(issueTime.Add(time.Hour))
	opts := Options{Config: cfg, Host: fixtureHost(t, "x86-baremetal-nvme"), Now: clk.now}
	v := newVendor(t)
	stop := startWith(t, opts)
	admin := adminclient.New(cfg.AdminSocket)
	req := activate(t, admin)
	file, _ := v.issue(req, "cust-1", leaseSpec)
	if _, err := install(admin, file, v.pub("cust-1")); err != nil {
		t.Fatal(err)
	}
	stop()

	// Booted once with the date in 2099, then corrected.
	clk.ns.Store(time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC).UnixNano())
	stop = startWith(t, opts)
	stop()
	clk.ns.Store(issueTime.Add(2 * time.Hour).UnixNano())
	startWith(t, opts)
	if p := status(t, admin).GetClockProblem(); !strings.Contains(p, "verified time (2099-") {
		t.Fatalf("clock problem: %q", p)
	}

	clk.add(time.Minute)
	newer, _ := v.issueAt(req, "cust-1", leaseSpec, clk.now())
	clk.add(time.Minute)
	resp, err := install(admin, newer, "")
	if err != nil {
		t.Fatal(err)
	}
	if l := resp.GetInstalled()[0]; !l.GetActive() {
		t.Fatalf("new license: %v", l)
	}
	st := status(t, admin)
	if st.GetClockProblem() != "" || !st.GetVerifiedTime().AsTime().Equal(clk.now()) {
		t.Errorf("after re-anchoring: problem %q, verified %v", st.GetClockProblem(), st.GetVerifiedTime().AsTime())
	}
	// The session certificate from the bad future is replaced, so clients connect again.
	deadline := time.Now().Add(5 * time.Second)
	for status(t, admin).GetSessionNotAfter().AsTime().Year() == 2099 {
		if time.Now().After(deadline) {
			t.Fatal("session certificate not rotated")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if resp := checkoutResult(t, cfg.AdminSocket, newClient("alice").checkout("viewer")); resp.GetDenial() != nil {
		t.Errorf("checkout: %v", resp)
	}
	if got := strings.Join(clockEvents(t, cfg.DataDir), ","); !strings.Contains(got, "clock.tamper,clock.reanchor,clock.ok") {
		t.Errorf("clock events: %s", got)
	}
}

func TestClockFileEvidence(t *testing.T) {
	cfg := testConfig(t)
	journal := filepath.Join(t.TempDir(), "system.journal")
	if err := os.WriteFile(journal, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ahead := issueTime.Add(72 * time.Hour)
	if err := os.Chtimes(journal, ahead, ahead); err != nil {
		t.Fatal(err)
	}
	startWith(t, Options{Config: cfg, Host: fixtureHost(t, "x86-baremetal-nvme"), Now: clock(issueTime.Add(time.Hour)),
		ClockEvidence: []string{journal}})
	if p := status(t, adminclient.New(cfg.AdminSocket)).GetClockProblem(); !strings.Contains(p, "71h0m0s behind the last change to "+journal) {
		t.Errorf("clock problem: %q", p)
	}
}

func TestClockWitnesses(t *testing.T) {
	cfg := testConfig(t)
	now := issueTime.Add(time.Hour)
	opts := Options{Config: cfg, Host: fixtureHost(t, "x86-baremetal-nvme"), Now: clock(now)}
	startLicensed(t, opts)
	admin := adminclient.New(cfg.AdminSocket)
	for _, user := range []string{"alice", "bob", "carol"} {
		req := newClient(user).checkout("viewer")
		req.ClientTime = timestamppb.New(now.Add(50 * time.Hour))
		if resp := checkoutResult(t, cfg.AdminSocket, req); resp.GetDenial() != nil {
			t.Fatalf("checkout: %v", resp) // client clocks never deny
		}
	}
	onlyLicense(t, admin) // evaluates, running the guard
	st := status(t, admin)
	if !strings.Contains(st.GetClockWarning(), "3 clients report clocks a median 50h0m0s ahead") || st.GetClockProblem() != "" {
		t.Errorf("warning %q, problem %q", st.GetClockWarning(), st.GetClockProblem())
	}
}

func TestClockMarkPersisted(t *testing.T) {
	ctx := context.Background()
	cfg := testConfig(t)
	clk := newTestClock(issueTime)
	opts := Options{Config: cfg, Host: fixtureHost(t, "x86-baremetal-nvme"), Now: clk.now}
	d := newDaemon(t, opts)
	d.checkClock(ctx)
	clk.add(59 * time.Minute)
	d.checkClock(ctx)
	clk.add(2 * time.Minute)
	d.checkClock(ctx) // an hour since the start: recorded in the chain
	clk.add(10 * time.Minute)
	if err := d.Close(); err != nil { // persists the verified time
		t.Fatal(err)
	}
	if got := strings.Join(clockEvents(t, cfg.DataDir), ","); got != "clock.mark" {
		t.Errorf("clock events: %s", got)
	}
	clk.add(-23 * time.Hour)
	d = newDaemon(t, opts)
	if got := d.now(); !got.Equal(issueTime.Add(71 * time.Minute)) {
		t.Errorf("verified time after restart = %v, want the time at shutdown", got)
	}
}
