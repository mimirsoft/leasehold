// SPDX-License-Identifier: Apache-2.0

package hostid

import (
	"github.com/mimirsoft/leasehold/pkg/license"
)

// Result is the outcome of matching the current host against a bound fingerprint.
type Result struct {
	// Score is the capped weight of bound components still present.
	Score int
	// Total is the capped weight of all bound components.
	Total int
	// MinScore and RequireStrong come from the license policy.
	MinScore      int
	RequireStrong bool
	// StrongMatched reports whether a component of weight >= StrongWeight matched.
	StrongMatched bool
	// Matched and Missing count bound components per kind. They never contain values.
	Matched map[string]int
	Missing map[string]int
	OK      bool
}

// Match scores current (this host's hashed components) against a license's bound
// fingerprint and applies its policy (Phase 1 design §3.5, decision D8).
func Match(bound license.HostID, current []license.HostComponent) Result {
	have := map[license.HostComponent]bool{}
	for _, c := range current {
		have[c] = true
	}
	r := Result{
		MinScore:      bound.Policy.MinScore,
		RequireStrong: bound.Policy.RequireStrong,
		Matched:       map[string]int{},
		Missing:       map[string]int{},
	}
	for _, c := range bound.Components {
		if have[c] {
			r.Matched[c.Kind]++
		} else {
			r.Missing[c.Kind]++
		}
	}
	for kind, n := range r.Matched {
		r.Score += capped(kind, n)
		if Weight(kind) >= StrongWeight {
			r.StrongMatched = true
		}
	}
	r.Total = totalWeight(bound.Components)
	r.OK = r.Score >= r.MinScore && (!r.RequireStrong || r.StrongMatched)
	return r
}

// DefaultPolicy returns the policy lh-vendor applies unless the vendor overrides it:
// at least 60% of the bound weight, a strong match if any strong component is bound,
// and virtual machines allowed (decisions D6 and D8).
func DefaultPolicy(bound []license.HostComponent) license.MatchPolicy {
	total := totalWeight(bound)
	strong := false
	for _, c := range bound {
		if Weight(c.Kind) >= StrongWeight {
			strong = true
		}
	}
	return license.MatchPolicy{
		MinScore:      max(1, (total*6+9)/10), // ceil(0.6 * total)
		RequireStrong: strong,
		AllowVirtual:  true,
	}
}

func totalWeight(components []license.HostComponent) int {
	counts := map[string]int{}
	for _, c := range components {
		counts[c.Kind]++
	}
	total := 0
	for kind, n := range counts {
		total += capped(kind, n)
	}
	return total
}

func capped(kind string, n int) int {
	return min(kindCap(kind), n*Weight(kind))
}
