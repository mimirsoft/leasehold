// SPDX-License-Identifier: Apache-2.0

package instancekey

import (
	"errors"
	"fmt"
	"io"
)

// Shamir secret sharing over GF(2^8) with the AES polynomial (x^8 + x^4 + x^3 + x + 1),
// applied byte by byte. A secret split with threshold k into n shares can be rebuilt
// from any k of them; fewer than k reveal nothing about it.
//
// The table lookups are not constant-time. That's acceptable here: an attacker able to
// observe cache timing on the server already has root on it (threat model A9).

var (
	gfExp [510]byte
	gfLog [256]byte
)

func init() {
	x := byte(1)
	for i := 0; i < 255; i++ {
		gfExp[i] = x
		gfLog[x] = byte(i)
		// multiply by the generator 3: x*2 ^ x
		x2 := x << 1
		if x&0x80 != 0 {
			x2 ^= 0x1b
		}
		x = x2 ^ x
	}
	for i := 255; i < len(gfExp); i++ {
		gfExp[i] = gfExp[i-255]
	}
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

func gfDiv(a, b byte) byte {
	if a == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+255-int(gfLog[b])]
}

// share is one point (x, y) of the polynomial, evaluated per secret byte.
type share struct {
	X byte   `json:"x"`
	Y []byte `json:"y"`
}

// split shares secret with threshold k among n shares with x = 1..n.
func split(secret []byte, k, n int, rnd io.Reader) ([]share, error) {
	if k < 1 || k > n || n > 255 {
		return nil, fmt.Errorf("shamir: invalid threshold %d of %d", k, n)
	}
	shares := make([]share, n)
	for i := range shares {
		shares[i] = share{X: byte(i + 1), Y: make([]byte, len(secret))}
	}
	coeffs := make([]byte, k) // coeffs[0] is the secret byte
	defer clear(coeffs)
	for b, s := range secret {
		coeffs[0] = s
		if _, err := io.ReadFull(rnd, coeffs[1:]); err != nil {
			return nil, err
		}
		for i := range shares {
			// Horner evaluation at x
			x, y := shares[i].X, byte(0)
			for d := k - 1; d >= 0; d-- {
				y = gfMul(y, x) ^ coeffs[d]
			}
			shares[i].Y[b] = y
		}
	}
	return shares, nil
}

// combine interpolates the polynomial at x = 0. All shares must have distinct, non-zero
// x and the same length. With fewer shares than the threshold the result is garbage,
// which callers detect by checking the derived key.
func combine(shares []share) ([]byte, error) {
	if len(shares) == 0 {
		return nil, errors.New("shamir: no shares")
	}
	size := len(shares[0].Y)
	seen := map[byte]bool{}
	for _, s := range shares {
		if s.X == 0 || seen[s.X] || len(s.Y) != size {
			return nil, errors.New("shamir: malformed or duplicate share")
		}
		seen[s.X] = true
	}
	secret := make([]byte, size)
	for i, si := range shares {
		// Lagrange basis polynomial for si evaluated at 0: prod x_j / (x_j - x_i).
		basis := byte(1)
		for j, sj := range shares {
			if i != j {
				basis = gfMul(basis, gfDiv(sj.X, sj.X^si.X))
			}
		}
		for b := range secret {
			secret[b] ^= gfMul(si.Y[b], basis)
		}
	}
	return secret, nil
}
