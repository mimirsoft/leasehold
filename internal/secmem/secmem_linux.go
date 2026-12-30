// SPDX-License-Identifier: Apache-2.0

//go:build linux

package secmem

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func mapRegion(n int) (*region, error) {
	if n <= 0 {
		return nil, fmt.Errorf("secmem: invalid size %d", n)
	}
	page := os.Getpagesize()
	size := (n + page - 1) / page * page
	mem, err := unix.Mmap(-1, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		return nil, fmt.Errorf("secmem: mmap: %w", err)
	}
	r := &region{mem: mem}
	_ = unix.Madvise(mem, unix.MADV_DONTDUMP) // best effort; old kernels lack it
	r.locked = unix.Mlock(mem) == nil
	return r, nil
}

func unmapRegion(r *region) {
	if r.locked {
		_ = unix.Munlock(r.mem)
	}
	_ = unix.Munmap(r.mem)
}

// HardenProcess makes the process non-dumpable and disables core dumps. A non-dumpable
// process produces no core file, and only root (CAP_SYS_PTRACE) can ptrace it or read
// its /proc/<pid>/mem. Call it once, early in main.
func HardenProcess() error {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("secmem: PR_SET_DUMPABLE: %w", err)
	}
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0}); err != nil {
		return fmt.Errorf("secmem: RLIMIT_CORE: %w", err)
	}
	return nil
}

// Dumpable reports whether the process is currently dumpable.
func Dumpable() bool {
	v, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	return err != nil || v != 0
}
