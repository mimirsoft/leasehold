// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package secmem

import "fmt"

// Leasehold servers run only on Linux (ADR-0004). Elsewhere, buffers are ordinary heap
// memory (still zeroed on Destroy) so the packages compile for development.

func mapRegion(n int) (*region, error) {
	if n <= 0 {
		return nil, fmt.Errorf("secmem: invalid size %d", n)
	}
	return &region{mem: make([]byte, n)}, nil
}

func unmapRegion(*region) {}

// HardenProcess is a no-op outside Linux.
func HardenProcess() error { return nil }

// Dumpable reports true outside Linux.
func Dumpable() bool { return true }
