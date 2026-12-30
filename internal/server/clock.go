// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/mimirsoft/leasehold/internal/server/clockguard"
	"github.com/mimirsoft/leasehold/internal/server/store"
	"github.com/mimirsoft/leasehold/pkg/license"
)

const (
	// metaClockVerified persists the verified time (the high-water mark). It's written
	// on every license evaluation (every maintenanceInterval) and at shutdown, so a
	// restart with the clock set back gains at most that much.
	metaClockVerified = "clock_verified"
	// clockMarkInterval is how often the verified time is also recorded in the event
	// chain, as an audit trail of what the server believed the time was.
	clockMarkInterval = time.Hour
)

// loadVerifiedTime returns the high-water mark left by earlier runs: the later of the
// persisted verified time and the last event in the chain.
func loadVerifiedTime(ctx context.Context, st *store.Store) (time.Time, error) {
	var mark time.Time
	switch v, err := st.Meta(ctx, metaClockVerified); {
	case errors.Is(err, store.ErrNotFound):
	case err != nil:
		return time.Time{}, err
	default:
		if mark, err = time.Parse(time.RFC3339Nano, v); err != nil {
			return time.Time{}, fmt.Errorf("stored verified time: %w", err)
		}
	}
	if seq := st.Head().Seq; seq > 0 {
		evs, err := st.Events(ctx, seq-1, 1, "")
		if err != nil {
			return time.Time{}, err
		}
		if len(evs) == 1 && evs[0].At.After(mark) {
			mark = evs[0].At
		}
	}
	return mark, nil
}

func (d *Daemon) newClockGuard(ctx context.Context, opts Options) error {
	verified, err := loadVerifiedTime(ctx, d.store)
	if err != nil {
		return fmt.Errorf("loading the clock guard's verified time: %w", err)
	}
	cfg := clockguard.Config{Wall: opts.Now, Elapsed: opts.ClockElapsed, Tolerance: opts.ClockTolerance,
		Evidence: opts.ClockEvidence, Verified: verified}
	if opts.Now != nil {
		// An injected clock isn't the system clock: no monotonic time passes on it
		// unless the test says so, and files' times aren't comparable with it.
		if cfg.Elapsed == nil {
			cfg.Elapsed = func() time.Duration { return 0 }
		}
	} else if cfg.Evidence == nil {
		cfg.Evidence = clockguard.DefaultEvidence
	}
	d.clock = clockguard.New(cfg)
	d.now = d.clock.Now
	d.lastClockMark = verified
	if verified.IsZero() { // a new database: chain.start records the time
		d.lastClockMark = d.now()
	}
	return nil
}

// checkClock runs the clock guard, persists the verified time, and records changes in
// the event chain. The caller re-evaluates the licenses (evaluateLicenses calls it).
func (d *Daemon) checkClock(ctx context.Context) clockguard.Status {
	st := d.clock.Check()
	d.clockMu.Lock()
	prev := d.clockStatus
	d.clockStatus = st
	mark := st.Verified.Sub(d.lastClockMark) >= clockMarkInterval
	if mark {
		d.lastClockMark = st.Verified
	}
	d.clockMu.Unlock()

	d.persistClock(ctx, st.Verified)
	data := map[string]string{"verified": st.Verified.UTC().Format(time.RFC3339Nano),
		"system": st.System.UTC().Format(time.RFC3339Nano)}
	var kind string
	switch {
	case st.Tampered() && !prev.Tampered():
		kind = "clock.tamper"
		data["problem"] = st.Problem
		d.log.Error("CLOCK TAMPERING: the system clock is behind its evidence; licenses are inactive until it is corrected",
			"system_clock", st.System, "verified_time", st.Verified, "behind", st.Behind.Round(time.Second).String(), "evidence", st.Evidence)
	case !st.Tampered() && prev.Tampered():
		kind = "clock.ok"
		d.log.Warn("the system clock was corrected; licenses are active again", "system_clock", st.System)
	case mark:
		kind = "clock.mark"
	}
	if kind != "" {
		if _, err := d.store.Append(ctx, store.Event{Kind: kind, At: st.Verified, Data: data}); err != nil {
			d.log.Error("recording a clock event", "kind", kind, "err", err)
		}
	}
	if st.Warning != "" && st.Warning != prev.Warning {
		d.log.Warn("client clocks disagree with this server's", "warning", st.Warning)
	}
	return st
}

func (d *Daemon) persistClock(ctx context.Context, verified time.Time) {
	if err := d.store.SetMeta(ctx, metaClockVerified, verified.UTC().Format(time.RFC3339Nano)); err != nil {
		d.log.Error("persisting the verified time", "err", err)
	}
}

// clockState returns the last check's result.
func (d *Daemon) clockState() clockguard.Status {
	d.clockMu.RLock()
	defer d.clockMu.RUnlock()
	return d.clockStatus
}

// setLicenseFloor tells the guard the newest issue time among the verified licenses.
func (d *Daemon) setLicenseFloor(verified map[string]*license.License) {
	var newest *license.License
	for _, l := range verified {
		if newest == nil || l.IssuedAt.After(newest.IssuedAt.Time) {
			newest = l
		}
	}
	if newest != nil {
		d.clock.SetLicenseFloor(newest.IssuedAt.Time, newest.LicenseID)
	}
}

// reanchorClock lets the install of a license newer than every installed one recover a
// verified time that ran ahead (clockguard.Guard.Reanchor). Call it before the
// license is stored, so its install event carries the corrected time.
func (d *Daemon) reanchorClock(ctx context.Context, newest *license.License) {
	from, to, ok := d.clock.Reanchor(newest.IssuedAt.Time)
	if !ok {
		return
	}
	d.persistClock(ctx, to)
	d.clockMu.Lock()
	d.lastClockMark = to
	d.clockMu.Unlock()
	if _, err := d.store.Append(ctx, store.Event{Kind: "clock.reanchor", At: to, Data: map[string]string{
		"from": from.UTC().Format(time.RFC3339Nano), "to": to.UTC().Format(time.RFC3339Nano), "license_id": newest.LicenseID,
	}}); err != nil {
		d.log.Error("recording a clock event", "kind", "clock.reanchor", "err", err)
	}
	d.log.Warn("verified time set back by a newly issued license: it was ahead of the system clock (a clock once set forward)",
		"from", from, "to", to, "license_id", newest.LicenseID)
	// The session certificate was issued in the bad future; clients wouldn't take it.
	d.requestRotation()
}
