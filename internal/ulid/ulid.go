// SPDX-License-Identifier: Apache-2.0

// Package ulid generates ULIDs (https://github.com/ulid/spec): 26-character,
// lexicographically time-sortable identifiers used for license and request ids.
package ulid

import (
	"crypto/rand"
	"time"
)

const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ" // Crockford base32

// New returns a ULID for time t with 80 random bits.
func New(t time.Time) string {
	var b [16]byte
	ms := uint64(t.UnixMilli()) //nolint:gosec // times before 1970 are not a concern
	for i := 5; i >= 0; i-- {
		b[i] = byte(ms)
		ms >>= 8
	}
	if _, err := rand.Read(b[6:]); err != nil {
		panic(err) // crypto/rand.Read never fails on supported platforms
	}
	return encode(b)
}

// encode writes 128 bits as 26 base32 characters (the first carries only 3 bits).
func encode(b [16]byte) string {
	var out [26]byte
	var acc uint64
	bits := 2 // 26*5 = 130 bits: two leading zero bits
	j := 0
	for _, x := range b {
		acc = acc<<8 | uint64(x)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out[j] = alphabet[(acc>>uint(bits))&31]
			j++
		}
	}
	return string(out[:])
}
