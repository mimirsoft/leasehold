// SPDX-License-Identifier: Apache-2.0

package instancekey

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func TestGF256(t *testing.T) {
	// Known AES-field products: {57}·{83} = {c1} (FIPS 197 §4.2), {57}·{13} = {fe}.
	if gfMul(0x57, 0x83) != 0xc1 || gfMul(0x57, 0x13) != 0xfe {
		t.Fatalf("gfMul wrong: %#x %#x", gfMul(0x57, 0x83), gfMul(0x57, 0x13))
	}
	for a := 1; a < 256; a++ {
		for b := 1; b < 256; b++ {
			if gfDiv(gfMul(byte(a), byte(b)), byte(b)) != byte(a) {
				t.Fatalf("div(mul(%d,%d),%d) != %d", a, b, b, a)
			}
		}
	}
}

// subsets calls f with every subset of shares (as a bitmask) — n is small in tests.
func subsets(n int, f func(mask int)) {
	for m := 1; m < 1<<n; m++ {
		f(m)
	}
}

func pick(shares []share, mask int) []share {
	var out []share
	for i := range shares {
		if mask&(1<<i) != 0 {
			out = append(out, shares[i])
		}
	}
	return out
}

func TestSplitCombine(t *testing.T) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	for n := 1; n <= 7; n++ {
		for k := 1; k <= n; k++ {
			shares, err := split(secret, k, n, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			subsets(n, func(mask int) {
				sub := pick(shares, mask)
				got, err := combine(sub)
				if err != nil {
					t.Fatal(err)
				}
				if ok := bytes.Equal(got, secret); ok != (len(sub) >= k) {
					t.Fatalf("k=%d n=%d with %d shares: recovered=%v", k, n, len(sub), ok)
				}
			})
		}
	}
}

func TestShamirRejects(t *testing.T) {
	if _, err := split([]byte{1}, 0, 3, rand.Reader); err == nil {
		t.Error("threshold 0 accepted")
	}
	if _, err := split([]byte{1}, 4, 3, rand.Reader); err == nil {
		t.Error("threshold above n accepted")
	}
	if _, err := split([]byte{1}, 1, 256, rand.Reader); err == nil {
		t.Error("256 shares accepted")
	}
	s, _ := split([]byte{1, 2}, 2, 3, rand.Reader)
	for name, bad := range map[string][]share{
		"none":      nil,
		"duplicate": {s[0], s[0]},
		"zero x":    {{X: 0, Y: []byte{1, 2}}, s[1]},
		"length":    {s[0], {X: 9, Y: []byte{1}}},
	} {
		if _, err := combine(bad); err == nil {
			t.Errorf("combine(%s) accepted", name)
		}
	}
}
