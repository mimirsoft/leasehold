// SPDX-License-Identifier: Apache-2.0

// Package clockguard protects leaseholdd against a system clock that is set back to
// keep expired licenses alive (design §9).
//
// The guard keeps a verified time: the later of the system clock and the high-water
// mark persisted by earlier runs, advanced by the monotonic clock while the daemon
// runs. Everything the daemon decides by time (license windows, lease expiry, session
// certificates) uses the verified time, so a clock set back has no effect on them.
// A clock more than the tolerance behind the verified time, behind a file that other
// services wrote, or behind the newest license's issue time is reported as tampering,
// and the daemon then makes its licenses inactive with CLOCK_TAMPERED until the clock
// is corrected.
package clockguard

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

// DefaultTolerance is how far behind its evidence the system clock may be before it
// counts as tampered. It covers a server that was down and booted with a drifted
// hardware clock before NTP corrected it.
const DefaultTolerance = 24 * time.Hour

// DefaultEvidence are files that other services write with the system clock: the
// timesyncd timestamp, the login records and the active journal. A clock set back
// leaves them modified "in the future" until they are next written.
var DefaultEvidence = []string{
	"/var/lib/systemd/timesync/clock",
	"/var/log/wtmp",
	"/var/log/journal/*/system.journal",
	"/run/log/journal/*/system.journal",
}

// Client clocks are only a warning (§9 step 3): the customer controls them as much as
// the server's. A warning needs a few distinct, recent clients.
const (
	witnessWindow = time.Hour
	maxWitnesses  = 256
	minWitnesses  = 3
)

// Config configures a Guard.
type Config struct {
	// Wall is the system clock; nil uses time.Now.
	Wall func() time.Time
	// Elapsed is monotonic time since some fixed point; nil uses the process's
	// monotonic clock. Wall-clock steps don't affect it.
	Elapsed func() time.Duration
	// Tolerance; zero means DefaultTolerance.
	Tolerance time.Duration
	// Evidence are file globs whose modification times bound the clock from below.
	Evidence []string
	// Verified is the verified time persisted by the last run (the high-water mark).
	Verified time.Time
}

// Guard is the clock guard. It is safe for concurrent use.
type Guard struct {
	wall     func() time.Time
	elapsed  func() time.Duration
	tol      time.Duration
	evidence []string

	mu        sync.Mutex
	base      time.Time     // verified time at baseEl
	baseEl    time.Duration // elapsed reading when base was set
	license   time.Time     // newest license issue time
	licenseID string
	witnesses map[string]witness
}

type witness struct {
	skew time.Duration // client clock minus verified time
	at   time.Time     // verified time when seen
}

// New starts a guard.
func New(cfg Config) *Guard {
	g := &Guard{wall: cfg.Wall, elapsed: cfg.Elapsed, tol: cfg.Tolerance, evidence: cfg.Evidence,
		witnesses: map[string]witness{}}
	if g.wall == nil {
		g.wall = time.Now
	}
	if g.elapsed == nil {
		start := time.Now()
		g.elapsed = func() time.Duration { return time.Since(start) }
	}
	if g.tol <= 0 {
		g.tol = DefaultTolerance
	}
	g.base, g.baseEl = cfg.Verified.Round(0), g.elapsed()
	g.Now() // the clock as of the start
	return g
}

// Tolerance returns the configured tolerance.
func (g *Guard) Tolerance() time.Duration { return g.tol }

// Now returns the verified time. It never goes backward: when the system clock is
// behind, time continues from the last verified reading at the monotonic rate. A
// system clock ahead is taken as is; a forward step can't be told from a correction,
// and only shortens licenses.
func (g *Guard) Now() time.Time {
	wall, el := g.wall().Round(0), g.elapsed()
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.advance(wall, el)
}

func (g *Guard) advance(wall time.Time, el time.Duration) time.Time {
	v := g.base.Add(el - g.baseEl)
	if wall.After(v) {
		g.base, g.baseEl = wall, el
		return wall
	}
	return v
}

// SetLicenseFloor records the newest issue time among the installed licenses. The
// vendor signed it, so the real time is at least that.
func (g *Guard) SetLicenseFloor(issuedAt time.Time, licenseID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.license, g.licenseID = issuedAt, licenseID
}

// Reanchor recovers from a verified time that ran ahead: when the system clock was
// once set far forward (a wrong date at boot) and then corrected, the high-water mark
// keeps the server "tampered" forever. A license issued after every installed one is
// the vendor's statement of the real time, so its install sets the verified time back
// to the later of its issue time and the system clock. It only acts when the verified
// time is more than the tolerance ahead of the system clock and issuedAt is newer
// than the current license floor, so each new license can do it once. It returns the
// verified time before and after.
func (g *Guard) Reanchor(issuedAt time.Time) (from, to time.Time, ok bool) {
	wall, el := g.wall().Round(0), g.elapsed()
	g.mu.Lock()
	defer g.mu.Unlock()
	from = g.advance(wall, el)
	if from.Sub(wall) <= g.tol || !issuedAt.After(g.license) {
		return from, from, false
	}
	to = issuedAt.Round(0)
	if wall.After(to) {
		to = wall
	}
	g.base, g.baseEl = to, el
	return from, to, true
}

// Witness records a client's clock reading, keyed by client.
func (g *Guard) Witness(client string, clientTime time.Time) {
	wall, el := g.wall().Round(0), g.elapsed()
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.advance(wall, el)
	if _, ok := g.witnesses[client]; !ok && len(g.witnesses) >= maxWitnesses {
		oldest := ""
		for k, w := range g.witnesses {
			if oldest == "" || w.at.Before(g.witnesses[oldest].at) {
				oldest = k
			}
		}
		delete(g.witnesses, oldest)
	}
	g.witnesses[client] = witness{skew: clientTime.Sub(now), at: now}
}

// Status is the result of a check.
type Status struct {
	// Verified is the verified time; System is the system clock.
	Verified, System time.Time
	// Problem starts with "CLOCK_TAMPERED:" when the system clock is behind its
	// evidence by more than the tolerance; empty otherwise.
	Problem string
	// Behind is how far the system clock is behind the strongest evidence (negative or
	// zero when it isn't), and Evidence describes that evidence.
	Behind   time.Duration
	Evidence string
	// Warning is set when recent clients' clocks disagree with the server's by more
	// than the tolerance. It doesn't make licenses inactive.
	Warning string
	// Witnesses is the number of clients that reported their clock in the last hour.
	Witnesses int
}

// Tampered reports whether Status found tampering.
func (s Status) Tampered() bool { return s.Problem != "" }

// Check compares the system clock with the evidence.
func (g *Guard) Check() Status {
	files := g.newestFile()
	wall, el := g.wall().Round(0), g.elapsed()
	g.mu.Lock()
	defer g.mu.Unlock()
	st := Status{Verified: g.advance(wall, el), System: wall}

	type item struct {
		at   time.Time
		desc string
	}
	items := []item{{st.Verified, "this server's verified time"}}
	if !g.license.IsZero() {
		items = append(items, item{g.license, "the issue time of license " + g.licenseID})
	}
	if files.path != "" {
		items = append(items, item{files.mod, "the last change to " + files.path})
	}
	best := items[0]
	for _, it := range items[1:] {
		if it.at.After(best.at) {
			best = it
		}
	}
	st.Behind, st.Evidence = best.at.Sub(wall), best.desc
	if st.Behind > g.tol {
		st.Problem = fmt.Sprintf("CLOCK_TAMPERED: the system clock reads %s, %s behind %s (%s); "+
			"licenses stay inactive until the clock is corrected", wall.UTC().Format(time.RFC3339),
			st.Behind.Round(time.Second), best.desc, best.at.UTC().Format(time.RFC3339))
	}

	var skews []time.Duration
	for k, w := range g.witnesses {
		if st.Verified.Sub(w.at) > witnessWindow {
			delete(g.witnesses, k)
			continue
		}
		skews = append(skews, w.skew)
	}
	st.Witnesses = len(skews)
	if len(skews) >= minWitnesses {
		slices.Sort(skews)
		median := skews[len(skews)/2]
		switch {
		case median > g.tol:
			st.Warning = fmt.Sprintf("%d clients report clocks a median %s ahead of this server's: its clock may have been set back",
				len(skews), median.Round(time.Second))
		case median < -g.tol:
			st.Warning = fmt.Sprintf("%d clients report clocks a median %s behind this server's",
				len(skews), (-median).Round(time.Second))
		}
	}
	return st
}

type fileEvidence struct {
	path string
	mod  time.Time
}

// newestFile returns the most recently modified evidence file. Files that don't exist
// or can't be read are skipped; they are only extra evidence.
func (g *Guard) newestFile() fileEvidence {
	var best fileEvidence
	for _, pattern := range g.evidence {
		paths, _ := filepath.Glob(pattern) // the only error is a bad pattern
		for _, p := range paths {
			fi, err := os.Stat(p)
			if err != nil || !fi.Mode().IsRegular() {
				continue
			}
			if m := fi.ModTime(); m.After(best.mod) {
				best = fileEvidence{p, m}
			}
		}
	}
	return best
}
