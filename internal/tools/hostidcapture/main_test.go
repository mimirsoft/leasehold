// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"maps"
	"os"
	"strings"
	"testing"

	"github.com/mimirsoft/leasehold/internal/hostidfixture"
	"github.com/mimirsoft/leasehold/pkg/hostid"
)

// TestCaptureRoundTrip captures a fixture "machine" and checks that the result is a
// valid fixture that yields the same component kinds, with every identifier replaced.
func TestCaptureRoundTrip(t *testing.T) {
	for _, name := range []string{"x86-baremetal-nvme", "x86-sata-lvm-luks", "arm64-rpi"} {
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile("../../../testdata/hostid/" + name + ".txt")
			if err != nil {
				t.Fatal(err)
			}
			machine, err := hostidfixture.Parse(data)
			if err != nil {
				t.Fatal(err)
			}
			machine.Privileged = true
			src := hostid.Source{FS: machine, PermAddr: machine.PermAddr, Getenv: machine.Getenv, Arch: "amd64"}

			out, orig, _, err := capture(src, bytes.Repeat([]byte{7}, 32))
			if err != nil {
				t.Fatal(err)
			}
			captured, err := hostidfixture.Parse(out)
			if err != nil {
				t.Fatalf("capture output is not a valid fixture: %v\n%s", err, out)
			}
			captured.Privileged = true
			again, err := hostid.Collect(hostid.Source{FS: captured, PermAddr: captured.PermAddr, Getenv: captured.Getenv, Arch: "amd64"})
			if err != nil {
				t.Fatal(err)
			}
			if !maps.Equal(orig.Kinds(), again.Kinds()) {
				t.Errorf("kinds after round trip = %v, want %v\n%s", again.Kinds(), orig.Kinds(), out)
			}
			if orig.Platform.Virtualization != again.Platform.Virtualization {
				t.Errorf("virtualization = %q, want %q", again.Platform.Virtualization, orig.Platform.Virtualization)
			}
			text := strings.ToLower(string(out))
			for _, c := range orig.Components {
				if strings.Contains(text, strings.ToLower(c.Value)) {
					t.Errorf("identifier %s=%s survived sanitization", c.Kind, c.Value)
				}
			}
		})
	}
}

func TestFakeShapes(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	tests := map[string]func(string) bool{
		"4c4c4544-0042-3510-8051-b4c04f4d3633": func(f string) bool { return len(f) == 36 && f[8] == '-' && f[23] == '-' },
		"b4:96:91:aa:bb:01":                    func(f string) bool { return strings.HasPrefix(f, "b4:96:91:") && len(f) == 17 },
		"S4EWNX0R123456":                       func(f string) bool { return len(f) == 14 },
	}
	for in, ok := range tests {
		f := fakeFor(in, key)
		if !ok(f) || f == in || fakeFor(in, key) != f {
			t.Errorf("fakeFor(%q) = %q: wrong shape, unchanged, or not deterministic", in, f)
		}
	}
}
