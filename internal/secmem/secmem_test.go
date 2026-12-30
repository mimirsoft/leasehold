// SPDX-License-Identifier: Apache-2.0

package secmem

import (
	"bytes"
	"os"
	"os/exec"
	"testing"
)

func TestBuffer(t *testing.T) {
	b, err := New(64)
	if err != nil {
		t.Fatal(err)
	}
	if got := b.Bytes(); len(got) != 64 || cap(got) != 64 || !bytes.Equal(got, make([]byte, 64)) {
		t.Fatalf("new buffer: len %d cap %d, zeroed %v", len(got), cap(got), bytes.Equal(got, make([]byte, 64)))
	}
	copy(b.Bytes(), bytes.Repeat([]byte{0xAA}, 64))
	t.Logf("locked into RAM: %v", b.Locked()) // depends on RLIMIT_MEMLOCK of the test environment
	r := b.region
	b.Destroy()
	if b.Bytes() != nil || b.Locked() {
		t.Error("buffer usable after Destroy")
	}
	if r.mem != nil {
		t.Error("region not released")
	}
	b.Destroy() // idempotent
	var nilBuf *Buffer
	nilBuf.Destroy()
}

func TestZeroedBeforeRelease(t *testing.T) {
	var atRelease []byte
	unmap = func(r *region) {
		atRelease = bytes.Clone(r.mem) // what the memory held when it was unmapped
		unmapRegion(r)
	}
	t.Cleanup(func() { unmap = unmapRegion })
	b, err := Copy(bytes.Repeat([]byte{0x55}, 32))
	if err != nil {
		t.Fatal(err)
	}
	b.Destroy()
	if len(atRelease) == 0 || !bytes.Equal(atRelease, make([]byte, len(atRelease))) {
		t.Fatalf("memory not zeroed before unmapping: %x", atRelease)
	}
}

func TestCopyAndSizes(t *testing.T) {
	src := []byte("private key bytes")
	b, err := Copy(src)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Destroy()
	if string(b.Bytes()) != "private key bytes" {
		t.Errorf("Copy = %q", b.Bytes())
	}
	big, err := New(3*os.Getpagesize() + 1) // spans several pages
	if err != nil {
		t.Fatal(err)
	}
	big.Destroy()
	if _, err := New(0); err == nil {
		t.Error("zero-size buffer accepted")
	}
}

// TestHardenProcess runs in a child process so the test binary itself stays dumpable.
func TestHardenProcess(t *testing.T) {
	if os.Getenv("SECMEM_HARDEN_CHILD") == "1" {
		if !Dumpable() {
			os.Exit(3) // tests should start dumpable
		}
		if err := HardenProcess(); err != nil {
			os.Exit(4)
		}
		if Dumpable() {
			os.Exit(5)
		}
		os.Exit(0)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestHardenProcess$") //nolint:gosec // re-runs this test binary
	cmd.Env = append(os.Environ(), "SECMEM_HARDEN_CHILD=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
}

func TestWithCopy(t *testing.T) {
	b, err := Copy([]byte("key"))
	if err != nil {
		t.Fatal(err)
	}
	var seen []byte
	if !b.WithCopy(func(h []byte) { seen = h; h[0] = 'X' }) {
		t.Fatal("WithCopy refused a live buffer")
	}
	if string(b.Bytes()) != "key" {
		t.Error("fn's writes leaked into the protected buffer")
	}
	if !bytes.Equal(seen, make([]byte, 3)) {
		t.Errorf("heap copy not zeroed after use: %q", seen)
	}
	b.Destroy()
	if b.WithCopy(func([]byte) { t.Error("fn called after Destroy") }) {
		t.Error("WithCopy succeeded after Destroy")
	}
}
