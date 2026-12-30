// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/types/known/timestamppb"

	adminv1 "github.com/mimirsoft/leasehold/gen/leasehold/admin/v1alpha"
	"github.com/mimirsoft/leasehold/internal/armor"
	"github.com/mimirsoft/leasehold/internal/server/leases"
	"github.com/mimirsoft/leasehold/internal/server/store"
	"github.com/mimirsoft/leasehold/pkg/hostid"
	"github.com/mimirsoft/leasehold/pkg/license"
)

// trustedKeys returns the vendor keys licenses must be signed with: compiled in for
// vendor builds, pinned in the database for the reference build.
func (d *Daemon) trustedKeys(ctx context.Context) ([]ed25519.PublicKey, error) {
	if d.vendorKeys != nil {
		return d.vendorKeys, nil
	}
	pinned, err := d.store.VendorKeys(ctx)
	if err != nil {
		return nil, err
	}
	var out []ed25519.PublicKey
	for _, s := range pinned {
		k, err := license.ParsePublicKey(s)
		if err != nil {
			return nil, fmt.Errorf("pinned vendor key: %w", err)
		}
		out = append(out, k)
	}
	return out, nil
}

func invalid(format string, args ...any) error {
	return connect.NewError(connect.CodeInvalidArgument, fmt.Sprintf(format, args...))
}

// installLicense verifies every block of a license file and stores them together
// (design §4 and §6). Blocks that can never be valid on this server (wrong signer,
// vendor, or instance) are rejected; blocks that fail a runtime check are stored and
// reported inactive, because the condition may change (a clock, a not_before date).
func (d *Daemon) installLicense(ctx context.Context, file []byte, vendorKey string) (*adminv1.InstallLicenseResponse, error) {
	if !d.haveInstanceKey() {
		return nil, errNoInstanceKey
	}
	blocks, err := license.ParseFile(file)
	if err != nil {
		return nil, invalid("%v", err)
	}
	keys, err := d.trustedKeys(ctx)
	if err != nil {
		return nil, err
	}
	var candidate ed25519.PublicKey
	if vendorKey != "" {
		if d.vendorKeys != nil {
			return nil, invalid("this leaseholdd has its vendor keys built in; --vendor-key is only for the reference build")
		}
		if candidate, err = license.ParsePublicKey(vendorKey); err != nil {
			return nil, invalid("--vendor-key: %v", err)
		}
		keys = append(keys, candidate)
	} else if len(keys) == 0 {
		return nil, connect.NewError(connect.CodeFailedPrecondition,
			"no vendor key is trusted yet: the first install needs --vendor-key (the vendor's lhpub1:... key, checked against what they published)")
	}
	ring, err := license.NewKeyRing(keys...)
	if err != nil {
		return nil, err
	}

	var toStore []store.LicenseBlock
	var newest *license.License
	usedCandidate := false
	for i, b := range blocks {
		v, err := license.Verify(b, ring)
		if err != nil {
			return nil, invalid("license block %d: %v", i+1, err)
		}
		l := v.License
		if l.Vendor != d.cfg.Vendor {
			return nil, invalid("license %s is for vendor %q; this leaseholdd serves %q", l.LicenseID, l.Vendor, d.cfg.Vendor)
		}
		if !l.Binding.InstanceKey.Equal(d.instKey()) {
			return nil, invalid("license %s was issued for another leaseholdd instance (key %s); this server's instance key is %s. Send the vendor an activation request from this server",
				l.LicenseID, l.Binding.InstanceKey.ID(), d.instKey().ID())
		}
		if newest == nil || l.IssuedAt.After(newest.IssuedAt.Time) {
			newest = l
		}
		if candidate != nil && v.KeyID == license.KeyID(candidate) {
			usedCandidate = true
		}
		toStore = append(toStore, store.LicenseBlock{
			LicenseID: l.LicenseID,
			Block:     armor.Format(license.Label, b.Payload, b.Alg, b.KeyID, b.Signature),
		})
	}
	var pins []store.VendorKey
	resp := &adminv1.InstallLicenseResponse{}
	if candidate != nil {
		if !usedCandidate {
			return nil, invalid("--vendor-key %s did not sign this license; nothing was installed", license.KeyID(candidate))
		}
		pins = append(pins, store.VendorKey{KeyID: license.KeyID(candidate), PublicKey: license.EncodePublicKey(candidate)})
		resp.PinnedKeyId = license.KeyID(candidate)
	}
	d.reanchorClock(ctx, newest)
	if err := d.store.Install(ctx, pins, toStore, d.now()); err != nil {
		if errors.Is(err, store.ErrExists) {
			return nil, connect.NewError(connect.CodeAlreadyExists, err.Error())
		}
		return nil, err
	}

	all, verified, err := d.evaluateLicenses(ctx)
	if err != nil {
		return nil, err
	}
	resealNote := d.resealToLicenses(ctx, all, verified)
	for _, st := range all {
		for _, b := range toStore {
			if st.GetLicenseId() == b.LicenseID {
				resp.Installed = append(resp.Installed, st)
			}
		}
	}
	for _, st := range resp.Installed {
		if resealNote != "" {
			st.Notes = append(st.Notes, resealNote)
		}
		d.log.Info("installed license", "license_id", st.GetLicenseId(), "product", st.GetProduct(),
			"active", st.GetActive(), "reason", st.GetInactiveReason())
	}
	return resp, nil
}

// evaluateAll re-verifies every installed license against the current host and time.
func (d *Daemon) evaluateAll(ctx context.Context) ([]*adminv1.LicenseStatus, error) {
	all, _, err := d.evaluateLicenses(ctx)
	return all, err
}

// evaluateLicenses is evaluateAll that also returns the verified licenses by id. It
// refreshes the lease engine's view of the licenses as a side effect.
func (d *Daemon) evaluateLicenses(ctx context.Context) ([]*adminv1.LicenseStatus, map[string]*license.License, error) {
	installed, err := d.store.Licenses(ctx)
	if err != nil {
		return nil, nil, err
	}
	keys, err := d.trustedKeys(ctx)
	if err != nil {
		return nil, nil, err
	}
	ring, err := license.NewKeyRing(keys...)
	if err != nil {
		return nil, nil, err
	}
	fp, err := d.fingerprint()
	if err != nil {
		d.setEntitlements(nil, "cannot read the host fingerprint: "+err.Error())
		return nil, nil, err
	}
	current := fp.Hashed(d.cfg.Vendor)

	verified := map[string]*license.License{}
	verifyErr := map[string]error{}
	for _, il := range installed {
		blocks, err := license.ParseFile(il.Block)
		if err == nil && len(blocks) != 1 {
			err = errors.New("stored block is not a single license")
		}
		if err == nil {
			var v *license.Verified
			if v, err = license.Verify(blocks[0], ring); err == nil {
				verified[il.LicenseID] = v.License
			}
		}
		verifyErr[il.LicenseID] = err
	}
	d.setLicenseFloor(verified)
	clock := d.checkClock(ctx)
	now := clock.Verified
	// Supersession comes from signed lists, so only verified licenses count.
	supersededBy := map[string]string{}
	for _, l := range verified {
		for _, old := range l.Supersedes {
			supersededBy[old] = l.LicenseID
		}
	}

	var out []*adminv1.LicenseStatus
	var ents []leases.Entitlement
	for _, il := range installed {
		l, ok := verified[il.LicenseID]
		if !ok {
			out = append(out, &adminv1.LicenseStatus{LicenseId: il.LicenseID,
				InactiveReason: fmt.Sprintf("does not verify: %v", verifyErr[il.LicenseID])})
			continue
		}
		st, problem := d.evaluate(l, supersededBy[il.LicenseID], fp, current, clock.Problem, now)
		out = append(out, st)
		// Superseded licenses are left out entirely, so a denial never blames them.
		if supersededBy[il.LicenseID] == "" {
			ents = append(ents, leases.Entitlement{License: l, Inactive: problem})
		}
	}
	d.setEntitlements(ents, "")
	return out, verified, nil
}

// resealer is implemented by key stores that can re-bind the key (SealedStore).
type resealer interface {
	Binding(ctx context.Context) ([]license.HostComponent, license.MatchPolicy, error)
	Reseal(ctx context.Context, host *hostid.Fingerprint, bound []license.HostComponent, policy license.MatchPolicy) error
}

// resealToLicenses re-binds the sealed instance key to the newest active license's
// signed binding (instance-key.md §4.2), so the key unlocks wherever that license
// matches, including when the vendor chose a more lenient policy than the default.
// Active licenses with the same component set are combined: the lowest min_score, and
// a strong match only if all of them require one. It returns a note for the operator,
// empty when nothing needed doing.
func (d *Daemon) resealToLicenses(ctx context.Context, statuses []*adminv1.LicenseStatus, verified map[string]*license.License) string {
	rs, ok := d.keys.(resealer)
	if !ok {
		return ""
	}
	d.resealMu.Lock()
	defer d.resealMu.Unlock()
	var target *license.License
	for _, st := range statuses { // oldest first, so the last active one is the newest
		if st.GetActive() {
			target = verified[st.GetLicenseId()]
		}
	}
	if target == nil {
		return ""
	}
	want := componentSet(target.Binding.HostID.Components)
	policy := target.Binding.HostID.Policy
	for _, st := range statuses {
		l := verified[st.GetLicenseId()]
		if st.GetActive() && l != nil && componentSet(l.Binding.HostID.Components) == want {
			policy.MinScore = min(policy.MinScore, l.Binding.HostID.Policy.MinScore)
			policy.RequireStrong = policy.RequireStrong && l.Binding.HostID.Policy.RequireStrong
		}
	}
	bound, current, err := rs.Binding(ctx)
	if err == nil && componentSet(bound) == want && current.MinScore == policy.MinScore && current.RequireStrong == policy.RequireStrong {
		return ""
	}
	fp, err := d.fingerprint()
	if err == nil {
		err = rs.Reseal(ctx, fp, target.Binding.HostID.Components, license.MatchPolicy{MinScore: policy.MinScore, RequireStrong: policy.RequireStrong})
	}
	if err != nil {
		d.log.Warn("could not reseal the instance key to the license binding", "license_id", target.LicenseID, "err", err)
		return "the instance key could not be resealed to this license's binding: " + err.Error()
	}
	d.log.Info("resealed instance key to license binding", "license_id", target.LicenseID,
		"min_score", policy.MinScore, "require_strong", policy.RequireStrong)
	return ""
}

func componentSet(cs []license.HostComponent) string {
	keys := make([]string, 0, len(cs))
	for _, c := range cs {
		keys = append(keys, c.Kind+"="+c.Hash)
	}
	slices.Sort(keys)
	return strings.Join(slices.Compact(keys), ",")
}

// evaluate applies the runtime checks of design §6 to one verified license. It also
// returns the problem apart from the time window (which the lease engine checks on
// every request), empty if there's none.
func (d *Daemon) evaluate(l *license.License, supersededBy string, fp *hostid.Fingerprint, current []license.HostComponent,
	clockProblem string, now time.Time) (*adminv1.LicenseStatus, string) {
	h := l.Binding.HostID
	m := hostid.Match(h, current)
	st := &adminv1.LicenseStatus{
		LicenseId:    l.LicenseID,
		Product:      l.Product,
		CustomerId:   l.Customer.ID,
		CustomerName: l.Customer.Name,
		SupersededBy: supersededBy,
		MatchScore:   int32(m.Score),    //nolint:gosec // small
		MatchMin:     int32(m.MinScore), //nolint:gosec // small
		MatchTotal:   int32(m.Total),    //nolint:gosec // small
	}
	if l.NotAfter != nil {
		st.NotAfter = timestamppb.New(l.NotAfter.Time)
	}
	for _, f := range l.Features {
		fs := &adminv1.FeatureSummary{Name: f.Name, Count: int32(f.Count), VersionMax: f.VersionMax} //nolint:gosec // validated
		if f.NotAfter != nil {
			fs.NotAfter = timestamppb.New(f.NotAfter.Time)
		}
		st.Features = append(st.Features, fs)
	}

	virtual := fp.Platform.Virtualization != hostid.VirtNone
	var reason string
	switch {
	case l.Vendor != d.cfg.Vendor:
		reason = fmt.Sprintf("license is for vendor %q", l.Vendor)
	case !l.Binding.InstanceKey.Equal(d.instKey()):
		reason = "bound to a different leaseholdd instance"
	case supersededBy != "":
		reason = "superseded by " + supersededBy
	case fp.Platform.Container != "":
		reason = "leaseholdd is running in a container"
	case virtual && !h.Policy.AllowVirtual:
		reason = fmt.Sprintf("license does not allow virtual machines (this host: %s)", fp.Platform.Virtualization)
	case !m.OK:
		reason = fmt.Sprintf("host fingerprint does not match: score %d of %d, %d required", m.Score, m.Total, m.MinScore)
		if m.RequireStrong && !m.StrongMatched {
			reason += ", and no strong identifier matched"
		}
		if len(m.Missing) > 0 {
			reason += fmt.Sprintf(" (changed: %s)", kindList(m.Missing))
		}
	case clockProblem != "":
		reason = clockProblem
	default:
		if v := d.denyingViolation(l); v != nil {
			reason = fmt.Sprintf("integrity violation under on_fork: deny (%s detected %s, integrity event %d; see lhctl integrity): "+
				"the vendor must issue a new license", v.Kind, v.DetectedAt.UTC().Format(time.RFC3339), v.ID)
		}
	}
	problem := reason
	if reason == "" {
		if err := l.CheckTime(now); err != nil {
			reason = err.Error()
		}
	}
	st.Active = reason == ""
	st.InactiveReason = reason
	if l.Renewal != nil {
		st.Notes = append(st.Notes, "renewal certificates are not enforced yet (Phase 1 task 18)")
	}
	return st, problem
}

func kindList(m map[string]int) string {
	var parts []string
	for k, n := range m {
		parts = append(parts, fmt.Sprintf("%s×%d", k, n))
	}
	return strings.Join(parts, ", ")
}
