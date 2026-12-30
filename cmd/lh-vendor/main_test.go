// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mimirsoft/leasehold/pkg/activation"
	"github.com/mimirsoft/leasehold/pkg/hostid"
	"github.com/mimirsoft/leasehold/pkg/license"
)

var fixedNow = time.Date(2027, 3, 1, 9, 30, 0, 0, time.UTC)

type harness struct {
	t      *testing.T
	dir    string
	env    map[string]string
	stdout bytes.Buffer
	stderr bytes.Buffer
}

func newHarness(t *testing.T) *harness {
	dir := t.TempDir()
	return &harness{t: t, dir: dir, env: map[string]string{
		"LH_KEYSTORE":            filepath.Join(dir, "ks"),
		"LH_KEYSTORE_PASSPHRASE": "test passphrase",
	}}
}

func (h *harness) run(args ...string) (int, string) {
	h.t.Helper()
	h.stdout.Reset()
	h.stderr.Reset()
	a := &app{stdout: &h.stdout, stderr: &h.stderr, getenv: func(k string) string { return h.env[k] },
		now: func() time.Time { return fixedNow }, workFactor: 10}
	code := a.run(args)
	return code, h.stdout.String() + h.stderr.String()
}

func (h *harness) mustRun(args ...string) string {
	h.t.Helper()
	code, out := h.run(args...)
	if code != 0 {
		h.t.Fatalf("lh-vendor %s: exit %d\n%s", strings.Join(args, " "), code, out)
	}
	return out
}

func (h *harness) path(name string) string { return filepath.Join(h.dir, name) }

// writeRequest simulates leaseholdd producing an activation request.
func (h *harness) writeRequest(name, vendor string, seed byte, fp *hostid.Fingerprint) {
	h.t.Helper()
	inst := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32))
	req := activation.New("01JREQUEST0000000000000000", vendor, license.Ed25519Key(inst.Public().(ed25519.PublicKey)), fp, "leaseholdd/test", fixedNow)
	data, err := activation.Sign(req, inst)
	if err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(h.path(name), data, 0o600); err != nil {
		h.t.Fatal(err)
	}
}

func bareMetal() *hostid.Fingerprint {
	return &hostid.Fingerprint{
		Components: []hostid.Component{
			{Kind: hostid.KindSMBIOSUUID, Value: "4c4c4544-0042-3510-8051-b4c04f4d3633"},
			{Kind: hostid.KindDiskSerial, Value: "S4EWNX0R123456"},
			{Kind: hostid.KindMachineID, Value: "5f2c7d6e8a9b4c0d9e1f2a3b4c5d6e7f"},
		},
		Platform: hostid.Platform{Arch: "amd64", Kernel: "6.8.0", Virtualization: hostid.VirtNone, Privileged: true},
	}
}

func TestEndToEnd(t *testing.T) {
	h := newHarness(t)
	h.mustRun("keystore", "init", "--vendor", "acme")
	out := h.mustRun("customer", "init", "cust-1234", "--bundle-dir", h.path("bundles"))
	if !strings.Contains(out, "lhpub1:") {
		t.Errorf("customer init output: %s", out)
	}
	h.mustRun("customer", "init", "cust-5678")
	if out := h.mustRun("customer", "list"); !strings.Contains(out, "cust-1234") || !strings.Contains(out, "cust-5678") {
		t.Errorf("customer list: %s", out)
	}

	// The bundle is what the vendor's build for this customer embeds.
	goFile, err := os.ReadFile(h.path("bundles/cust-1234/leasehold_keys.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(goFile), `const LicensePublicKey = "lhpub1:`) || !strings.Contains(string(goFile), "package leaseholdkeys") {
		t.Errorf("Go bundle:\n%s", goFile)
	}
	for _, f := range []string{"leasehold_keys.h", "leasehold_keys.json"} {
		if _, err := os.Stat(h.path("bundles/cust-1234/" + f)); err != nil {
			t.Error(err)
		}
	}

	if err := os.WriteFile(h.path("order.yaml"), []byte(h.mustRun("issue", "--example")), 0o600); err != nil {
		t.Fatal(err)
	}
	h.writeRequest("server.lhreq", "acme", 2, bareMetal())

	if out := h.mustRun("inspect", h.path("server.lhreq")); !strings.Contains(out, "proof of possession") {
		t.Errorf("inspect request: %s", out)
	}

	out = h.mustRun("issue", "--customer", "cust-1234", "--spec", h.path("order.yaml"),
		"--request", h.path("server.lhreq"), "--out", h.path("cust.lic"))
	if !strings.Contains(out, "Issued license") {
		t.Errorf("issue output: %s", out)
	}
	if code, _ := h.run("issue", "--customer", "cust-1234", "--spec", h.path("order.yaml"),
		"--request", h.path("server.lhreq"), "--out", h.path("cust.lic")); code == 0 {
		t.Error("issue overwrote an existing file without --force")
	}

	out = h.mustRun("inspect", h.path("cust.lic"))
	for _, want := range []string{"cust-1234 (Example Corp)", "solver-pro", "every 30 days", "user_host"} {
		if !strings.Contains(out, want) {
			t.Errorf("inspect lacks %q:\n%s", want, out)
		}
	}

	out = h.mustRun("verify", h.path("cust.lic"), "--customer", "cust-1234", "--request", h.path("server.lhreq"))
	if !strings.Contains(out, "OK") || !strings.Contains(out, "score 9/9") {
		t.Errorf("verify: %s", out)
	}

	// Per-customer isolation: customer 5678's build rejects customer 1234's license.
	if code, out := h.run("verify", h.path("cust.lic"), "--customer", "cust-5678"); code == 0 || !strings.Contains(out, "untrusted key") {
		t.Errorf("verify with another customer's key: exit %d\n%s", code, out)
	}
	// A request from a different server doesn't match the license's binding.
	h.writeRequest("other.lhreq", "acme", 9, bareMetal())
	if code, out := h.run("verify", h.path("cust.lic"), "--customer", "cust-1234", "--request", h.path("other.lhreq")); code == 0 || !strings.Contains(out, "different instance key") {
		t.Errorf("verify against another server's request: exit %d\n%s", code, out)
	}
	// Expired after term_days.
	if code, _ := h.run("verify", h.path("cust.lic"), "--customer", "cust-1234", "--at", "2030-01-01T00:00:00Z"); code == 0 {
		t.Error("verify accepted an expired license")
	}
}

func TestIssueRefusals(t *testing.T) {
	h := newHarness(t)
	h.mustRun("keystore", "init", "--vendor", "acme")
	h.mustRun("customer", "init", "cust-1")
	if err := os.WriteFile(h.path("order.yaml"), []byte("product: solver\nfeatures: [{name: f, count: 1}]\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	docker := bareMetal()
	docker.Platform.Container = "docker"
	h.writeRequest("docker.lhreq", "acme", 2, docker)
	if code, out := h.run("issue", "--customer", "cust-1", "--spec", h.path("order.yaml"), "--request", h.path("docker.lhreq")); code == 0 || !strings.Contains(out, "container") {
		t.Errorf("container request: exit %d\n%s", code, out)
	}

	h.writeRequest("wrong-vendor.lhreq", "globex", 2, bareMetal())
	if code, out := h.run("issue", "--customer", "cust-1", "--spec", h.path("order.yaml"), "--request", h.path("wrong-vendor.lhreq")); code == 0 || !strings.Contains(out, "different vendor") {
		t.Errorf("wrong vendor: exit %d\n%s", code, out)
	}

	h.env["LH_KEYSTORE_PASSPHRASE"] = "wrong"
	h.writeRequest("ok.lhreq", "acme", 2, bareMetal())
	if code, out := h.run("issue", "--customer", "cust-1", "--spec", h.path("order.yaml"), "--request", h.path("ok.lhreq"), "--out", h.path("x.lic")); code == 0 || !strings.Contains(out, "cannot decrypt") {
		t.Errorf("wrong passphrase: exit %d\n%s", code, out)
	}
	if _, err := os.Stat(h.path("x.lic")); err == nil {
		t.Error("a license file was written despite the failure")
	}
}

func TestUsage(t *testing.T) {
	h := newHarness(t)
	for _, args := range [][]string{{}, {"bogus"}, {"customer", "init"}, {"issue", "--customer", "x"}} {
		if code, _ := h.run(args...); code == 0 {
			t.Errorf("lh-vendor %v succeeded", args)
		}
	}
	if out := h.mustRun("version"); !strings.Contains(out, "lh-vendor") {
		t.Errorf("version: %s", out)
	}
}
