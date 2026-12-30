// SPDX-License-Identifier: Apache-2.0

// Package issue turns an order spec plus a verified activation request into a license
// (Phase 1 design §4). It applies the policy defaults and the issue-time safety checks;
// cmd/lh-vendor adds the keystore and file handling around it.
package issue

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/mimirsoft/leasehold/internal/ulid"
	"github.com/mimirsoft/leasehold/pkg/activation"
	"github.com/mimirsoft/leasehold/pkg/hostid"
	"github.com/mimirsoft/leasehold/pkg/license"
)

// DefaultRenewalPeriodDays is used when a spec doesn't set renewal_period_days
// (decision R2).
const DefaultRenewalPeriodDays = 30

// Spec is the vendor's order description, usually a YAML file.
type Spec struct {
	LicenseID    string `yaml:"license_id"`
	Product      string `yaml:"product"`
	CustomerName string `yaml:"customer_name"`
	// NotBefore and NotAfter are RFC 3339 times. TermDays may replace NotAfter.
	NotBefore string        `yaml:"not_before"`
	NotAfter  string        `yaml:"not_after"`
	TermDays  int           `yaml:"term_days"`
	Features  []FeatureSpec `yaml:"features"`
	// RenewalPeriodDays: nil means the default (30); 0 means no renewal.
	RenewalPeriodDays *int              `yaml:"renewal_period_days"`
	OnFork            string            `yaml:"on_fork"`
	Policy            PolicySpec        `yaml:"policy"`
	Supersedes        []string          `yaml:"supersedes"`
	Metadata          map[string]string `yaml:"metadata"`
}

// FeatureSpec describes one feature.
type FeatureSpec struct {
	Name          string            `yaml:"name"`
	Count         int               `yaml:"count"`
	VersionMax    string            `yaml:"version_max"`
	NotAfter      string            `yaml:"not_after"`
	DupGroup      string            `yaml:"dup_group"`
	MaxLeaseTTL   int               `yaml:"max_lease_ttl"`
	BorrowMaxDays int               `yaml:"borrow_max_days"`
	Attributes    map[string]string `yaml:"attributes"`
}

// PolicySpec overrides the default host-match policy (decisions D6 and D8).
type PolicySpec struct {
	MinScore      *int  `yaml:"min_score"`
	RequireStrong *bool `yaml:"require_strong"`
	AllowVirtual  *bool `yaml:"allow_virtual"`
}

// ParseSpec reads a YAML (or JSON) spec. Unknown fields are errors, so typos in an
// order don't silently produce a different license.
func ParseSpec(r io.Reader) (*Spec, error) {
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true)
	var s Spec
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("spec: %w", err)
	}
	return &s, nil
}

// Params is everything needed to issue one license.
type Params struct {
	Vendor     string
	CustomerID string
	Spec       *Spec
	Request    *activation.Request
	// RenewalKey is the customer's renewal key, used if the spec asks for renewal.
	RenewalKey license.PublicKey
	Now        time.Time
	// AllowWeak permits issuing when the server reported no strong component.
	AllowWeak bool
}

// Errors from Build.
var (
	ErrContainer   = errors.New("issue: the server runs in a container; node fingerprints are not meaningful there (decision D4)")
	ErrVirtual     = errors.New("issue: the server is a virtual machine but the spec sets allow_virtual: false")
	ErrWeak        = errors.New("issue: the server reported no strong host component; pass --allow-weak to issue anyway")
	ErrVendor      = errors.New("issue: the activation request is for a different vendor")
	ErrNoComponent = errors.New("issue: the activation request has no host components")
)

// Build creates the license and returns warnings for the vendor to review. It doesn't
// sign; the caller signs with the customer's license key.
func Build(p Params) (*license.License, []string, error) {
	s, req := p.Spec, p.Request
	var warnings []string
	switch {
	case req.Vendor != p.Vendor:
		return nil, nil, fmt.Errorf("%w (%q, keystore is %q)", ErrVendor, req.Vendor, p.Vendor)
	case req.Platform.Container != "":
		return nil, nil, fmt.Errorf("%w: %s", ErrContainer, req.Platform.Container)
	case len(req.HostID.Components) == 0:
		return nil, nil, ErrNoComponent
	}

	policy := hostid.DefaultPolicy(req.HostID.Components)
	if s.Policy.MinScore != nil {
		policy.MinScore = *s.Policy.MinScore
	}
	if s.Policy.RequireStrong != nil {
		policy.RequireStrong = *s.Policy.RequireStrong
	}
	if s.Policy.AllowVirtual != nil {
		policy.AllowVirtual = *s.Policy.AllowVirtual
	}
	virtual := req.Platform.Virtualization != "" && req.Platform.Virtualization != hostid.VirtNone
	if virtual {
		if !policy.AllowVirtual {
			return nil, nil, fmt.Errorf("%w (%s)", ErrVirtual, req.Platform.Virtualization)
		}
		warnings = append(warnings, fmt.Sprintf("server is a %s virtual machine: a clone of it would be detected, not prevented (design §8.3)", req.Platform.Virtualization))
	}
	if !hasStrong(req.HostID.Components) {
		if !p.AllowWeak {
			return nil, nil, ErrWeak
		}
		warnings = append(warnings, "weak binding: no strong host component; the license is easier to move to another server")
	}
	if !req.Platform.Privileged {
		warnings = append(warnings, "the server could not read root-only hardware IDs; check that leaseholdd runs with CAP_DAC_READ_SEARCH")
	}

	issued := license.NewTime(p.Now)
	notBefore := issued
	if s.NotBefore != "" {
		t, err := parseTime("not_before", s.NotBefore)
		if err != nil {
			return nil, nil, err
		}
		notBefore = t
	}
	var notAfter *license.Time
	switch {
	case s.NotAfter != "" && s.TermDays != 0:
		return nil, nil, errors.New("spec: set not_after or term_days, not both")
	case s.NotAfter != "":
		t, err := parseTime("not_after", s.NotAfter)
		if err != nil {
			return nil, nil, err
		}
		notAfter = &t
	case s.TermDays > 0:
		t := license.NewTime(notBefore.AddDate(0, 0, s.TermDays))
		notAfter = &t
	case s.TermDays < 0:
		return nil, nil, errors.New("spec: term_days must be positive")
	default:
		warnings = append(warnings, "perpetual license: no not_after or term_days")
	}

	id := s.LicenseID
	if id == "" {
		id = ulid.New(p.Now)
	}
	l := &license.License{
		FormatVersion: license.FormatVersion,
		LicenseID:     id,
		Vendor:        p.Vendor,
		Product:       s.Product,
		Customer:      license.Customer{ID: p.CustomerID, Name: s.CustomerName},
		IssuedAt:      issued,
		NotBefore:     &notBefore,
		NotAfter:      notAfter,
		Binding: license.Binding{
			Type:        license.BindingServer,
			InstanceKey: req.InstanceKey,
			HostID:      license.HostID{Scheme: req.HostID.Scheme, Components: req.HostID.Components, Policy: policy},
			OnFork:      s.OnFork,
		},
		Supersedes: s.Supersedes,
		Metadata:   s.Metadata,
	}
	if l.Binding.OnFork == "" {
		l.Binding.OnFork = license.OnForkWarn
	}
	for _, f := range s.Features {
		lf := license.Feature{
			Name: f.Name, Count: f.Count, VersionMax: f.VersionMax, DupGroup: f.DupGroup,
			MaxLeaseTTL: f.MaxLeaseTTL, BorrowMaxDays: f.BorrowMaxDays, Attributes: f.Attributes,
		}
		if f.NotAfter != "" {
			t, err := parseTime("features."+f.Name+".not_after", f.NotAfter)
			if err != nil {
				return nil, nil, err
			}
			lf.NotAfter = &t
		}
		l.Features = append(l.Features, lf)
	}

	period := DefaultRenewalPeriodDays
	if s.RenewalPeriodDays != nil {
		period = *s.RenewalPeriodDays
	}
	if period > 0 {
		l.Renewal = &license.Renewal{PeriodDays: period, RenewalKey: p.RenewalKey}
	} else {
		warnings = append(warnings, "no renewal: the license can't be revoked before it expires")
	}

	if err := l.Validate(); err != nil {
		return nil, nil, err
	}
	return l, warnings, nil
}

func hasStrong(components []license.HostComponent) bool {
	for _, c := range components {
		if hostid.Weight(c.Kind) >= hostid.StrongWeight {
			return true
		}
	}
	return false
}

func parseTime(field, s string) (license.Time, error) {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return license.Time{}, fmt.Errorf("spec: %s: %w", field, err)
	}
	if t.Nanosecond() != 0 {
		return license.Time{}, fmt.Errorf("spec: %s: sub-second precision is not allowed", field)
	}
	return license.NewTime(t), nil
}

// Example returns a commented example spec, for `lh-vendor issue --example`.
func Example() []byte {
	return bytes.TrimLeft([]byte(`
# Order spec for lh-vendor issue. The customer id comes from --customer.
product: solver
customer_name: Example Corp
# not_before defaults to now. Use not_after or term_days.
term_days: 365
features:
  - name: solver-pro
    count: 5
    version_max: "2027.06"     # newest product version covered (optional)
    dup_group: user_host       # none | user | host | user_host (default none)
    attributes: {max_cores: "64"}
  - name: solver-basic
    count: 20
renewal_period_days: 30        # default 30; 0 disables renewal (decision R2)
on_fork: warn                  # warn | deny (decision D5)
# policy:                      # host-match overrides; defaults are 60% + strong
#   min_score: 9
#   allow_virtual: false
metadata:
  order: PO-778
`), "\n")
}
