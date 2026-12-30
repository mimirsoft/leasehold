// SPDX-License-Identifier: Apache-2.0

// Package secmem keeps private keys out of swap and core dumps
// (docs/design/instance-key.md §5.4).
//
// Buffers are backed by their own anonymous memory mappings, locked into RAM (mlock),
// excluded from core dumps (MADV_DONTDUMP), and zeroed before they're unmapped. If the
// memory-lock limit is too low, buffers fall back to unlocked mappings and Locked
// reports false; the daemon warns rather than refusing to start.
//
// Limits, stated plainly: Go's crypto packages make short-lived internal copies of key
// material on the heap and stack, which this package can't control, and root can read
// any process's memory. This shortens exposure; it doesn't eliminate it.
package secmem

import (
	"runtime"
	"sync"
	"sync/atomic"
)

// Buffer is a fixed-size region of protected memory.
type Buffer struct {
	mu     sync.Mutex
	region *region
	n      int
}

// lockFailures counts buffers that couldn't be locked into RAM.
var lockFailures atomic.Int64

// New returns a zeroed buffer of n bytes.
func New(n int) (*Buffer, error) {
	r, err := mapRegion(n)
	if err != nil {
		return nil, err
	}
	if !r.locked {
		lockFailures.Add(1)
	}
	b := &Buffer{region: r, n: n}
	// Safety net only: callers must Destroy buffers explicitly.
	runtime.AddCleanup(b, func(r *region) { r.destroy() }, r)
	return b, nil
}

// Copy returns a new buffer holding a copy of src. The caller should clear src.
func Copy(src []byte) (*Buffer, error) {
	b, err := New(len(src))
	if err != nil {
		return nil, err
	}
	copy(b.Bytes(), src)
	return b, nil
}

// Bytes returns the buffer's memory, or nil after Destroy.
func (b *Buffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.region == nil {
		return nil
	}
	return b.region.mem[:b.n:b.n]
}

// Locked reports whether the buffer is locked into RAM.
func (b *Buffer) Locked() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.region != nil && b.region.locked
}

// WithCopy calls fn with a temporary Go-heap copy of the buffer, then zeroes the copy.
// It returns false (without calling fn) after Destroy.
//
// Use it to hand keys to the standard library's crypto: since Go 1.24, crypto/ed25519
// caches each private key's expanded form keyed by a weak pointer to the key's memory,
// and weak pointers only work on Go-heap memory, so signing directly from a mapped
// buffer crashes the runtime. The library's cached expanded key also lives on the heap
// until the copy is garbage collected; that's one of the documented limits above.
func (b *Buffer) WithCopy(fn func(heap []byte)) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.region == nil {
		return false
	}
	heap := make([]byte, b.n)
	copy(heap, b.region.mem[:b.n])
	defer clear(heap)
	fn(heap)
	return true
}

// Destroy zeroes and releases the buffer. It's safe to call more than once.
func (b *Buffer) Destroy() {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.region != nil {
		b.region.destroy()
		b.region = nil
	}
}

// LockFailures returns how many buffers couldn't be locked into RAM since start.
func LockFailures() int64 { return lockFailures.Load() }

// region is one mapping. destroy is idempotent so the cleanup and Destroy can both run.
type region struct {
	once   sync.Once
	mem    []byte
	locked bool
}

// unmap releases a region's mapping; tests replace it to inspect memory at release.
var unmap = unmapRegion

func (r *region) destroy() {
	r.once.Do(func() {
		clear(r.mem)
		unmap(r)
		r.mem = nil
	})
}
