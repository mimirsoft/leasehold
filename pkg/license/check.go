// SPDX-License-Identifier: Apache-2.0

package license

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Errors for runtime checks of a verified license.
var (
	ErrNotYetValid        = errors.New("license: not yet valid")
	ErrExpired            = errors.New("license: expired")
	ErrFeatureNotLicensed = errors.New("license: feature not licensed")
	ErrVersionNotCovered  = errors.New("license: product version not covered")
)

// CheckTime checks the license-wide validity window (spec §7 step 5). now should come
// from the clock-integrity guard, not directly from the system clock.
func (l *License) CheckTime(now time.Time) error {
	if l.NotBefore != nil && now.Before(l.NotBefore.Time) {
		return fmt.Errorf("%w until %s", ErrNotYetValid, l.NotBefore.Format(TimeLayout))
	}
	if l.NotAfter != nil && now.After(l.NotAfter.Time) {
		return fmt.Errorf("%w at %s", ErrExpired, l.NotAfter.Format(TimeLayout))
	}
	return nil
}

// Feature returns the named feature.
func (l *License) Feature(name string) (*Feature, error) {
	for i := range l.Features {
		if l.Features[i].Name == name {
			return &l.Features[i], nil
		}
	}
	return nil, fmt.Errorf("%w: %s", ErrFeatureNotLicensed, name)
}

// CheckFeature looks up a feature and checks the license window, the feature's own
// expiry, and that productVersion is covered (spec §7 steps 5 and 8). An empty
// productVersion skips the version check.
func (l *License) CheckFeature(name, productVersion string, now time.Time) (*Feature, error) {
	if err := l.CheckTime(now); err != nil {
		return nil, err
	}
	f, err := l.Feature(name)
	if err != nil {
		return nil, err
	}
	if f.NotAfter != nil && now.After(f.NotAfter.Time) {
		return nil, fmt.Errorf("%w: feature %s at %s", ErrExpired, name, f.NotAfter.Format(TimeLayout))
	}
	if f.VersionMax != "" && productVersion != "" {
		cmp, err := CompareVersions(productVersion, f.VersionMax)
		if err != nil {
			return nil, err
		}
		if cmp > 0 {
			return nil, fmt.Errorf("%w: %s > %s", ErrVersionNotCovered, productVersion, f.VersionMax)
		}
	}
	return f, nil
}

// CompareVersions compares dot-separated integer versions numerically, treating missing
// trailing parts as zero: "2027.06" == "2027.6" == "2027.6.0", and "2027.10" > "2027.9".
func CompareVersions(a, b string) (int, error) {
	va, err := parseVersion(a)
	if err != nil {
		return 0, err
	}
	vb, err := parseVersion(b)
	if err != nil {
		return 0, err
	}
	n := max(len(va), len(vb))
	va = append(va, make([]uint64, n-len(va))...)
	vb = append(vb, make([]uint64, n-len(vb))...)
	return slices.Compare(va, vb), nil
}

func parseVersion(s string) ([]uint64, error) {
	parts := strings.Split(s, ".")
	if len(parts) > 8 {
		return nil, fmt.Errorf("version %q has more than 8 parts", s)
	}
	out := make([]uint64, len(parts))
	for i, p := range parts {
		if p == "" || strings.TrimLeft(p, "0123456789") != "" {
			return nil, fmt.Errorf("version %q: parts must be non-empty decimal integers", s)
		}
		n, err := strconv.ParseUint(p, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("version %q: %w", s, err)
		}
		out[i] = n
	}
	return out, nil
}
