// SPDX-License-Identifier: Apache-2.0

package ulid

import (
	"strings"
	"testing"
	"time"
)

func TestEncodeKnown(t *testing.T) {
	// From the ULID spec: all-zero and all-one values.
	if got := encode([16]byte{}); got != "00000000000000000000000000" {
		t.Errorf("zero = %s", got)
	}
	var ones [16]byte
	for i := range ones {
		ones[i] = 0xff
	}
	if got := encode(ones); got != "7ZZZZZZZZZZZZZZZZZZZZZZZZZ" {
		t.Errorf("max = %s", got)
	}
}

func TestNew(t *testing.T) {
	t1 := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	a, b := New(t1), New(t1.Add(time.Millisecond))
	if len(a) != 26 || strings.Trim(a, alphabet) != "" {
		t.Fatalf("New = %q", a)
	}
	if a[:10] >= b[:10] {
		t.Errorf("time prefix not sortable: %s >= %s", a, b)
	}
	if x, y := New(t1), New(t1); x == y {
		t.Error("random part repeated")
	}
}
