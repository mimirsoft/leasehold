// SPDX-License-Identifier: Apache-2.0

// Package license implements the Leasehold license file format: the payload model,
// validation, canonical signing, and verification. See docs/spec/license-format.md.
package license

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// FormatVersion is the payload format version this package reads and writes.
const FormatVersion = 1

// TimeLayout is the only accepted time format: RFC 3339, UTC, second precision.
const TimeLayout = "2006-01-02T15:04:05Z"

// Key algorithms accepted for instance and renewal keys (decision K3).
const (
	AlgEd25519   = "ed25519"
	AlgECDSAP256 = "ecdsa-p256"
)

// BindingServer is the only binding type (ADR-0005).
const BindingServer = "server"

// HostIDScheme is the host fingerprint scheme defined in the Phase 1 design §3.
const HostIDScheme = "lh1"

// Valid values for Binding.OnFork and Feature.DupGroup.
const (
	OnForkWarn = "warn"
	OnForkDeny = "deny"

	DupGroupNone     = "none"
	DupGroupUser     = "user"
	DupGroupHost     = "host"
	DupGroupUserHost = "user_host"
)

// Renewal period limits in days (decision R2).
const (
	MinRenewalPeriodDays = 7
	MaxRenewalPeriodDays = 365
)

// License is the signed payload of a license file.
type License struct {
	FormatVersion int               `json:"format_version"`
	LicenseID     string            `json:"license_id"`
	Vendor        string            `json:"vendor"`
	Product       string            `json:"product"`
	Customer      Customer          `json:"customer"`
	IssuedAt      Time              `json:"issued_at"`
	NotBefore     *Time             `json:"not_before,omitempty"`
	NotAfter      *Time             `json:"not_after,omitempty"`
	Binding       Binding           `json:"binding"`
	Features      []Feature         `json:"features"`
	Supersedes    []string          `json:"supersedes,omitempty"`
	Renewal       *Renewal          `json:"renewal,omitempty"`
	Metadata      map[string]string `json:"metadata,omitempty"`
}

// Customer identifies the licensee. Name is informational.
type Customer struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Binding ties the license to exactly one leaseholdd instance.
type Binding struct {
	Type        string    `json:"type"`
	InstanceKey PublicKey `json:"instance_key"`
	HostID      HostID    `json:"hostid"`
	OnFork      string    `json:"on_fork,omitempty"`
}

// PublicKey is an algorithm-tagged public key; Key is standard base64 of the raw key
// (32 bytes for Ed25519, a 65-byte uncompressed SEC1 point for ECDSA P-256).
type PublicKey struct {
	Alg string `json:"alg"`
	Key string `json:"key"`
}

// HostID is the hashed fingerprint of the bound server plus its match policy.
type HostID struct {
	Scheme     string          `json:"scheme"`
	Components []HostComponent `json:"components"`
	Policy     MatchPolicy     `json:"policy"`
}

// HostComponent is one hashed fingerprint component.
type HostComponent struct {
	Kind string `json:"kind"`
	Hash string `json:"hash"`
}

// MatchPolicy decides whether the current host still matches the bound fingerprint.
type MatchPolicy struct {
	MinScore      int  `json:"min_score"`
	RequireStrong bool `json:"require_strong"`
	AllowVirtual  bool `json:"allow_virtual"`
}

// Feature is one licensed entitlement.
type Feature struct {
	Name          string            `json:"name"`
	VersionMax    string            `json:"version_max,omitempty"`
	Count         int               `json:"count"`
	NotAfter      *Time             `json:"not_after,omitempty"`
	DupGroup      string            `json:"dup_group,omitempty"`
	MaxLeaseTTL   int               `json:"max_lease_ttl,omitempty"`
	BorrowMaxDays int               `json:"borrow_max_days,omitempty"`
	Attributes    map[string]string `json:"attributes,omitempty"`
}

// Renewal makes the license usable only while a renewal certificate signed by
// RenewalKey covers the current time (docs/design/license-renewal.md).
type Renewal struct {
	PeriodDays int       `json:"period_days"`
	RenewalKey PublicKey `json:"renewal_key"`
}

// Time is a timestamp serialized strictly as TimeLayout.
type Time struct {
	time.Time
}

// NewTime returns t in UTC truncated to whole seconds.
func NewTime(t time.Time) Time {
	return Time{t.UTC().Truncate(time.Second)}
}

// MarshalJSON implements json.Marshaler.
func (t Time) MarshalJSON() ([]byte, error) {
	if t.Nanosecond() != 0 {
		return nil, fmt.Errorf("license: time %v has sub-second precision", t.Time)
	}
	return []byte(`"` + t.UTC().Format(TimeLayout) + `"`), nil
}

// UnmarshalJSON implements json.Unmarshaler. It accepts only the exact TimeLayout form;
// time.Parse alone would also accept fractional seconds.
func (t *Time) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("license: time must be a string: %w", err)
	}
	parsed, err := time.Parse(TimeLayout, s)
	if err != nil || parsed.Format(TimeLayout) != s {
		return fmt.Errorf("license: time %q is not in %s form", s, TimeLayout)
	}
	t.Time = parsed
	return nil
}

var (
	identRe   = regexp.MustCompile(`^[a-z0-9-]{2,64}$`)
	idRe      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	featureRe = regexp.MustCompile(`^[a-z0-9._-]{1,64}$`)
	kindRe    = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
)

// Validate checks the license against the schema in the spec. It does not check time
// windows, bindings, or renewals; those depend on runtime context.
func (l *License) Validate() error {
	var v validator
	if l.FormatVersion != FormatVersion {
		return fmt.Errorf("%w: format_version %d", ErrUnsupportedVersion, l.FormatVersion)
	}
	v.match("license_id", l.LicenseID, idRe)
	v.match("vendor", l.Vendor, identRe)
	v.match("product", l.Product, identRe)
	v.match("customer.id", l.Customer.ID, idRe)
	v.check(len(l.Customer.Name) <= 256, "customer.name", "longer than 256 bytes")
	v.check(!l.IssuedAt.IsZero(), "issued_at", "missing")
	if l.NotBefore != nil && l.NotAfter != nil {
		v.check(!l.NotAfter.Before(l.NotBefore.Time), "not_after", "before not_before")
	}
	l.Binding.validate(&v)
	v.check(len(l.Features) > 0, "features", "at least one feature is required")
	seen := map[string]bool{}
	for i, f := range l.Features {
		f.validate(&v, fmt.Sprintf("features[%d]", i))
		v.check(!seen[f.Name], fmt.Sprintf("features[%d].name", i), "duplicate feature "+f.Name)
		seen[f.Name] = true
	}
	for i, id := range l.Supersedes {
		v.match(fmt.Sprintf("supersedes[%d]", i), id, idRe)
	}
	if l.Renewal != nil {
		p := l.Renewal.PeriodDays
		v.check(p >= MinRenewalPeriodDays && p <= MaxRenewalPeriodDays, "renewal.period_days",
			fmt.Sprintf("must be %d-%d", MinRenewalPeriodDays, MaxRenewalPeriodDays))
		v.err("renewal.renewal_key", l.Renewal.RenewalKey.Validate())
	}
	validateStringMap(&v, "metadata", l.Metadata)
	return v.result()
}

func (b *Binding) validate(v *validator) {
	v.check(b.Type == BindingServer, "binding.type", `must be "server"`)
	v.err("binding.instance_key", b.InstanceKey.Validate())
	v.check(b.OnFork == "" || b.OnFork == OnForkWarn || b.OnFork == OnForkDeny, "binding.on_fork", `must be "warn" or "deny"`)
	h := b.HostID
	v.check(h.Scheme == HostIDScheme, "binding.hostid.scheme", `must be "lh1"`)
	v.check(len(h.Components) > 0, "binding.hostid.components", "at least one component is required")
	for i, c := range h.Components {
		path := fmt.Sprintf("binding.hostid.components[%d]", i)
		v.match(path+".kind", c.Kind, kindRe)
		raw, err := base64.RawURLEncoding.DecodeString(c.Hash)
		v.check(err == nil && len(raw) == 16, path+".hash", "must be 16 bytes, unpadded base64url")
	}
	v.check(h.Policy.MinScore >= 1, "binding.hostid.policy.min_score", "must be at least 1")
}

func (f *Feature) validate(v *validator, path string) {
	v.match(path+".name", f.Name, featureRe)
	if f.VersionMax != "" {
		_, err := parseVersion(f.VersionMax)
		v.err(path+".version_max", err)
	}
	v.check(f.Count >= 0, path+".count", "must not be negative")
	switch f.DupGroup {
	case "", DupGroupNone, DupGroupUser, DupGroupHost, DupGroupUserHost:
	default:
		v.add(path+".dup_group", "unknown value "+f.DupGroup)
	}
	v.check(f.MaxLeaseTTL >= 0, path+".max_lease_ttl", "must not be negative")
	v.check(f.BorrowMaxDays >= 0, path+".borrow_max_days", "must not be negative")
	validateStringMap(v, path+".attributes", f.Attributes)
}

func validateStringMap(v *validator, path string, m map[string]string) {
	for k, val := range m {
		v.check(k != "" && len(k) <= 64, path, fmt.Sprintf("key %q must be 1-64 bytes", k))
		v.check(len(val) <= 1024, path+"."+k, "longer than 1024 bytes")
	}
}

// Validate checks the algorithm and encoding of the key.
func (k PublicKey) Validate() error {
	raw, err := base64.StdEncoding.DecodeString(k.Key)
	if err != nil {
		return fmt.Errorf("key is not standard base64: %w", err)
	}
	switch k.Alg {
	case AlgEd25519:
		if len(raw) != 32 {
			return fmt.Errorf("ed25519 key must be 32 bytes, got %d", len(raw))
		}
	case AlgECDSAP256:
		if _, err := ecdh.P256().NewPublicKey(raw); err != nil {
			return fmt.Errorf("invalid P-256 point: %w", err)
		}
	default:
		return fmt.Errorf("%w: %q", ErrUnsupportedAlg, k.Alg)
	}
	return nil
}

// validator collects field errors so one Validate call reports all of them.
type validator struct {
	problems []string
}

func (v *validator) add(path, msg string) {
	v.problems = append(v.problems, path+": "+msg)
}

func (v *validator) check(ok bool, path, msg string) {
	if !ok {
		v.add(path, msg)
	}
}

func (v *validator) match(path, s string, re *regexp.Regexp) {
	v.check(re.MatchString(s), path, fmt.Sprintf("%q does not match %s", s, re))
}

func (v *validator) err(path string, err error) {
	if err != nil {
		v.add(path, err.Error())
	}
}

func (v *validator) result() error {
	if len(v.problems) == 0 {
		return nil
	}
	return fmt.Errorf("%w: %s", ErrInvalid, strings.Join(v.problems, "; "))
}
