// SPDX-License-Identifier: Apache-2.0

package clockguard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2027, 3, 1, 9, 0, 0, 0, time.UTC)

// clocks is a settable system clock and monotonic clock.
type clocks struct {
	wall time.Time
	el   time.Duration
}

func (c *clocks) guard(cfg Config) *Guard {
	cfg.Wall = func() time.Time { return c.wall }
	cfg.Elapsed = func() time.Duration { return c.el }
	return New(cfg)
}

// pass lets d of real time go by: both clocks advance.
func (c *clocks) pass(d time.Duration) { c.wall, c.el = c.wall.Add(d), c.el+d }

func TestNowNeverGoesBack(t *testing.T) {
	c := &clocks{wall: t0}
	g := c.guard(Config{})
	if got := g.Now(); !got.Equal(t0) {
		t.Fatalf("Now = %v", got)
	}
	c.pass(time.Hour)
	c.wall = c.wall.Add(-3 * time.Hour) // set back
	if got := g.Now(); !got.Equal(t0.Add(time.Hour)) {
		t.Errorf("after setting the clock back: Now = %v, want the verified time", got)
	}
	c.pass(time.Minute) // verified time keeps running at the monotonic rate
	if got := g.Now(); !got.Equal(t0.Add(time.Hour + time.Minute)) {
		t.Errorf("Now = %v", got)
	}
	c.wall = t0.Add(48 * time.Hour) // forward steps are taken
	if got := g.Now(); !got.Equal(c.wall) {
		t.Errorf("forward step: Now = %v", got)
	}
}

func TestPersistedMark(t *testing.T) {
	// Restarted with the clock 23 h behind the last run's mark: within tolerance, but
	// time continues from the mark, so nothing is gained.
	c := &clocks{wall: t0.Add(-23 * time.Hour)}
	g := c.guard(Config{Verified: t0})
	st := g.Check()
	if st.Tampered() || !st.Verified.Equal(t0) || st.Behind != 23*time.Hour {
		t.Errorf("23 h behind: %+v", st)
	}
	// 25 h behind: tampered, until the clock is corrected.
	c = &clocks{wall: t0.Add(-25 * time.Hour)}
	g = c.guard(Config{Verified: t0})
	st = g.Check()
	if !st.Tampered() || !strings.HasPrefix(st.Problem, "CLOCK_TAMPERED:") ||
		!strings.Contains(st.Problem, "25h0m0s behind this server's verified time") {
		t.Fatalf("25 h behind: %+v", st)
	}
	c.wall = t0.Add(time.Minute)
	if st := g.Check(); st.Tampered() {
		t.Errorf("after correcting the clock: %+v", st)
	}
}

func TestSetBackWhileRunning(t *testing.T) {
	// Setting the clock back a little each day doesn't freeze time: the verified time
	// runs on, and the gap grows until it trips.
	c := &clocks{wall: t0}
	g := c.guard(Config{})
	for day := 1; ; day++ {
		c.pass(24 * time.Hour)
		c.wall = c.wall.Add(-20 * time.Hour)
		st := g.Check()
		if st.Tampered() {
			if day != 2 {
				t.Errorf("tripped on day %d", day)
			}
			break
		}
		if day > 2 {
			t.Fatal("never tripped")
		}
	}
}

func TestLicenseFloor(t *testing.T) {
	c := &clocks{wall: t0}
	g := c.guard(Config{})
	g.SetLicenseFloor(t0.Add(23*time.Hour), "lic-1")
	if st := g.Check(); st.Tampered() || !st.Verified.Equal(t0) {
		t.Errorf("license 23 h ahead (a vendor clock ahead): %+v", st)
	}
	g.SetLicenseFloor(t0.Add(30*time.Hour), "lic-2")
	if st := g.Check(); !st.Tampered() || !strings.Contains(st.Problem, "issue time of license lic-2") {
		t.Errorf("license 30 h ahead: %+v", st)
	}
}

func TestFileEvidence(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"wtmp", "j1/system.journal", "j2/system.journal"} {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, t0, t0); err != nil {
			t.Fatal(err)
		}
	}
	future := filepath.Join(dir, "j2/system.journal")
	if err := os.Chtimes(future, t0, t0.Add(48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	c := &clocks{wall: t0}
	evidence := []string{filepath.Join(dir, "missing"), filepath.Join(dir, "wtmp"), filepath.Join(dir, "*/system.journal"), dir}
	g := c.guard(Config{Evidence: evidence})
	st := g.Check()
	if !st.Tampered() || !strings.Contains(st.Problem, "the last change to "+future) {
		t.Fatalf("journal modified 48 h ahead: %+v", st)
	}
	// File evidence makes the clock tampered, but isn't folded into the verified time:
	// the files are rewritten (with the corrected clock) and so heal themselves.
	if !st.Verified.Equal(t0) {
		t.Errorf("verified = %v", st.Verified)
	}
	if err := os.Chtimes(future, t0, t0); err != nil {
		t.Fatal(err)
	}
	if st := g.Check(); st.Tampered() {
		t.Errorf("after the file was rewritten: %+v", st)
	}
}

func TestReanchor(t *testing.T) {
	// The clock was once set to 2099, then corrected: the mark keeps the server tampered.
	c := &clocks{wall: t0}
	g := c.guard(Config{Verified: time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)})
	g.SetLicenseFloor(t0.Add(-40*24*time.Hour), "old")
	if !g.Check().Tampered() {
		t.Fatal("not tampered")
	}
	// Only a license newer than every installed one re-anchors.
	if _, _, ok := g.Reanchor(t0.Add(-50 * 24 * time.Hour)); ok {
		t.Error("an older license re-anchored")
	}
	from, to, ok := g.Reanchor(t0.Add(-time.Hour))
	if !ok || from.Year() != 2099 || !to.Equal(t0) {
		t.Fatalf("Reanchor = %v, %v, %v", from, to, ok)
	}
	if st := g.Check(); st.Tampered() || !st.Verified.Equal(t0) {
		t.Errorf("after re-anchoring: %+v", st)
	}
	// Without tampering there's nothing to recover from: no lowering the mark.
	c.pass(time.Hour)
	c.wall = c.wall.Add(-2 * time.Hour)
	if _, _, ok := g.Reanchor(t0.Add(time.Minute)); ok {
		t.Error("re-anchored without tampering")
	}
	// A clock still wrong after re-anchoring stays tampered, now by the license.
	c2 := &clocks{wall: t0.Add(-72 * time.Hour)}
	g2 := c2.guard(Config{Verified: t0.Add(24 * 365 * time.Hour)})
	if _, to, ok := g2.Reanchor(t0); !ok || !to.Equal(t0) {
		t.Fatalf("Reanchor = %v, %v", to, ok)
	}
	g2.SetLicenseFloor(t0, "new")
	if st := g2.Check(); !st.Tampered() {
		t.Errorf("clock 72 h before the new license: %+v", st)
	}
}

func TestWitnesses(t *testing.T) {
	c := &clocks{wall: t0}
	g := c.guard(Config{})
	ahead := t0.Add(48 * time.Hour)
	g.Witness("a", ahead)
	g.Witness("b", ahead)
	g.Witness("b", ahead) // the same client counts once
	if st := g.Check(); st.Warning != "" || st.Witnesses != 2 {
		t.Errorf("two clients: %+v", st)
	}
	g.Witness("c", t0.Add(time.Minute))
	if st := g.Check(); st.Warning == "" || !strings.Contains(st.Warning, "set back") || st.Tampered() {
		t.Errorf("median of three ahead: %+v", st)
	}
	// Witnesses older than the window are dropped.
	c.pass(2 * time.Hour)
	if st := g.Check(); st.Witnesses != 0 || st.Warning != "" {
		t.Errorf("after an hour: %+v", st)
	}
	for _, id := range []string{"x", "y", "z"} {
		g.Witness(id, c.wall.Add(-30*time.Hour))
	}
	if st := g.Check(); !strings.Contains(st.Warning, "behind this server's") {
		t.Errorf("clients behind: %+v", st)
	}
	// The table is bounded.
	for i := range maxWitnesses + 10 {
		g.Witness(string(rune('A'+i)), c.wall)
	}
	if n := len(g.witnesses); n != maxWitnesses {
		t.Errorf("%d witnesses kept", n)
	}
}
