// SPDX-License-Identifier: Apache-2.0

package hostidfixture

import (
	"errors"
	"io/fs"
	"testing"
	"testing/fstest"
)

const sample = `A test machine.
-- sys/class/net/eth0 -> ../../devices/pci/net/eth0 --
-- sys/devices/pci/net/eth0/address --
b4:96:91:aa:bb:01
-- sys/devices/pci/net/eth0/device -> ../.. --
-- !sys/class/dmi/id/product_uuid --
4c4c4544-0042-3510-8051-b4c04f4d3633
-- dev/mapper/root -> /dev/dm-0 --
-- dev/dm-0 --
-- loop/a -> b --
-- loop/b -> a --
-- empty/ --
-- ethtool/eth0/permaddr --
b4:96:91:aa:bb:01
-- env/KUBERNETES_SERVICE_HOST --
10.0.0.1
`

func parse(t *testing.T) *FS {
	t.Helper()
	f, err := Parse([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestResolveSymlinks(t *testing.T) {
	f := parse(t)
	if got, err := f.ReadFile("sys/class/net/eth0/address"); err != nil || string(got) != "b4:96:91:aa:bb:01\n" {
		t.Errorf("read through link = %q, %v", got, err)
	}
	if _, err := fs.Stat(f, "sys/class/net/eth0/device"); err != nil {
		t.Errorf("Stat through two links: %v", err)
	}
	if target, err := fs.ReadLink(f, "sys/class/net/eth0"); err != nil || target != "../../devices/pci/net/eth0" {
		t.Errorf("ReadLink = %q, %v", target, err)
	}
	if fi, err := fs.Lstat(f, "sys/class/net/eth0"); err != nil || fi.Mode()&fs.ModeSymlink == 0 {
		t.Errorf("Lstat should not follow the link: %v, %v", fi, err)
	}
	if _, err := fs.Stat(f, "dev/mapper/root"); err != nil {
		t.Errorf("absolute link target: %v", err)
	}
	if _, err := f.ReadFile("loop/a"); err == nil {
		t.Error("symlink loop not detected")
	}
	if _, err := f.ReadFile("sys/class/net/eth1/address"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing file error = %v", err)
	}
	if f.Description != "A test machine.\n" {
		t.Errorf("Description = %q", f.Description)
	}
}

func TestRootOnly(t *testing.T) {
	f := parse(t)
	if _, err := f.ReadFile("sys/class/dmi/id/product_uuid"); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("unprivileged read error = %v, want ErrPermission", err)
	}
	f.Privileged = true
	if _, err := f.ReadFile("sys/class/dmi/id/product_uuid"); err != nil {
		t.Errorf("privileged read: %v", err)
	}
}

func TestPseudoFiles(t *testing.T) {
	f := parse(t)
	if hw, err := f.PermAddr("eth0"); err != nil || hw.String() != "b4:96:91:aa:bb:01" {
		t.Errorf("PermAddr = %v, %v", hw, err)
	}
	if v := f.Getenv("KUBERNETES_SERVICE_HOST"); v != "10.0.0.1" {
		t.Errorf("Getenv = %q", v)
	}
}

// TestFSConformance runs the standard library's fs.FS conformance checks.
func TestFSConformance(t *testing.T) {
	f, err := Parse([]byte("-- a/b --\nx\n-- a/c/d --\ny\n-- e/ --\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := fstest.TestFS(f, "a/b", "a/c/d", "e"); err != nil {
		t.Fatal(err)
	}
}

func TestParseErrors(t *testing.T) {
	for name, data := range map[string]string{
		"duplicate":       "-- a --\n-- a --\n",
		"file under file": "-- a --\nx\n-- a/b --\n",
		"content on link": "-- a -> b --\nnot allowed\n",
		"absolute path":   "-- /etc/x --\n",
		"parent escape":   "-- ../x --\n",
	} {
		if _, err := Parse([]byte(data)); err == nil {
			t.Errorf("%s: Parse accepted %q", name, data)
		}
	}
}

func TestBuilderRoundTrip(t *testing.T) {
	b := NewBuilder()
	b.File("etc/machine-id", []byte("abc"), false)
	b.File("sys/x/serial", []byte("S1\n"), true)
	b.Link("sys/class/net/eth0", "../../devices/eth0")
	b.Dir("sys/devices/eth0")
	f, err := Parse(b.Bytes("captured\nby test"))
	if err != nil {
		t.Fatalf("Parse(Builder output): %v\n%s", err, b.Bytes(""))
	}
	f.Privileged = true
	if got, _ := f.ReadFile("etc/machine-id"); string(got) != "abc\n" {
		t.Errorf("machine-id = %q", got)
	}
	if got, _ := f.ReadFile("sys/x/serial"); string(got) != "S1\n" {
		t.Errorf("serial = %q", got)
	}
	if _, err := fs.Stat(f, "sys/class/net/eth0"); err != nil {
		t.Errorf("link to empty dir: %v", err)
	}
}
