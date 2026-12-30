// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect/v2"

	adminv1 "github.com/mimirsoft/leasehold/gen/leasehold/admin/v1alpha"
	"github.com/mimirsoft/leasehold/gen/leasehold/admin/v1alpha/adminv1alphaconnect"
	"github.com/mimirsoft/leasehold/internal/hostidfixture"
	"github.com/mimirsoft/leasehold/internal/issue"
	"github.com/mimirsoft/leasehold/internal/server/adminclient"
	"github.com/mimirsoft/leasehold/pkg/activation"
	"github.com/mimirsoft/leasehold/pkg/hostid"
	"github.com/mimirsoft/leasehold/pkg/instancekey"
	"github.com/mimirsoft/leasehold/pkg/keystore"
	"github.com/mimirsoft/leasehold/pkg/license"
)

var issueTime = time.Date(2027, 3, 1, 9, 0, 0, 0, time.UTC)

func clock(t time.Time) func() time.Time { return func() time.Time { return t } }

func fixtureHost(t *testing.T, name string) *hostid.Source {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("../../testdata/hostid", name+".txt"))
	if err != nil {
		t.Fatal(err)
	}
	f, err := hostidfixture.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	f.Privileged = true // leaseholdd runs with CAP_DAC_READ_SEARCH
	return &hostid.Source{FS: f, PermAddr: f.PermAddr, Getenv: f.Getenv, Arch: "amd64"}
}

// vendor plays the vendor's side with the real keystore and issuing code.
type vendor struct {
	t     *testing.T
	ks    *keystore.Keystore
	creds keystore.Credentials
}

func newVendor(t *testing.T) *vendor {
	t.Helper()
	ks, err := keystore.Init(t.TempDir(), "acme", keystore.Encryption{Mode: keystore.ModePassphrase})
	if err != nil {
		t.Fatal(err)
	}
	v := &vendor{t: t, ks: ks, creds: keystore.Credentials{Passphrase: "p", WorkFactor: 10}}
	for _, c := range []string{"cust-1", "cust-2"} {
		if _, err := ks.AddCustomer(c, v.creds); err != nil {
			t.Fatal(err)
		}
	}
	return v
}

func (v *vendor) pub(customer string) string {
	e, err := v.ks.Entry(customer)
	if err != nil {
		v.t.Fatal(err)
	}
	return e.LicensePublicKey
}

func (v *vendor) issue(reqFile []byte, customer, spec string) ([]byte, *license.License) {
	v.t.Helper()
	return v.issueAt(reqFile, customer, spec, issueTime)
}

// issueAt issues a license as of a given time.
func (v *vendor) issueAt(reqFile []byte, customer, spec string, at time.Time) ([]byte, *license.License) {
	v.t.Helper()
	req, err := activation.Parse(reqFile)
	if err != nil {
		v.t.Fatal(err)
	}
	s, err := issue.ParseSpec(strings.NewReader(spec))
	if err != nil {
		v.t.Fatal(err)
	}
	e, _ := v.ks.Entry(customer)
	l, _, err := issue.Build(issue.Params{Vendor: "acme", CustomerID: customer, Spec: s, Request: req,
		RenewalKey: e.RenewalKey, Now: at})
	if err != nil {
		v.t.Fatal(err)
	}
	priv, err := v.ks.LicenseKey(customer, v.creds)
	if err != nil {
		v.t.Fatal(err)
	}
	data, err := license.Sign(l, priv)
	if err != nil {
		v.t.Fatal(err)
	}
	return data, l
}

const spec = "product: solver\ncustomer_name: Example Corp\nterm_days: 365\nfeatures: [{name: solver-pro, count: 5}]\n"

func activate(t *testing.T, c adminv1alphaconnect.AdminServiceClient) []byte {
	t.Helper()
	act, err := c.GenerateActivation(context.Background(), &adminv1.GenerateActivationRequest{})
	if err != nil {
		t.Fatal(err)
	}
	return act.GetRequest()
}

func install(c adminv1alphaconnect.AdminServiceClient, file []byte, key string) (*adminv1.InstallLicenseResponse, error) {
	return c.InstallLicense(context.Background(), &adminv1.InstallLicenseRequest{File: file, VendorKey: key})
}

func listLicenses(t *testing.T, c adminv1alphaconnect.AdminServiceClient) map[string]*adminv1.LicenseStatus {
	t.Helper()
	resp, err := c.ListLicenses(context.Background(), &adminv1.ListLicensesRequest{})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]*adminv1.LicenseStatus{}
	for _, l := range resp.GetLicenses() {
		out[l.GetLicenseId()] = l
	}
	return out
}

func TestActivationRoundTrip(t *testing.T) {
	v := newVendor(t)
	cfg := testConfig(t)
	startWith(t, Options{Config: cfg, Host: fixtureHost(t, "x86-baremetal-nvme"), Now: clock(issueTime.Add(time.Hour))})
	c := adminclient.New(cfg.AdminSocket)
	ctx := context.Background()

	st, err := c.Status(ctx, &adminv1.StatusRequest{})
	if err != nil || len(st.GetInstanceKeyId()) != 16 {
		t.Fatalf("status: %v, %v", st, err)
	}
	act, err := c.GenerateActivation(ctx, &adminv1.GenerateActivationRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if !act.GetPrivileged() || act.GetComponentKinds()[hostid.KindSMBIOSUUID] != 1 || act.GetVirtualization() != hostid.VirtNone {
		t.Errorf("activation summary = %v", act)
	}
	req, err := activation.Parse(act.GetRequest())
	if err != nil || req.InstanceKey.ID() != st.GetInstanceKeyId() || req.Vendor != "acme" {
		t.Fatalf("activation request: %+v, %v", req, err)
	}

	lic, first := v.issue(act.GetRequest(), "cust-1", spec)

	if _, err := install(c, lic, ""); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("first install without --vendor-key: %v", err)
	}
	if _, err := install(c, lic, v.pub("cust-2")); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("install with another customer's key: %v", err)
	}
	resp, err := install(c, lic, v.pub("cust-1"))
	if err != nil {
		t.Fatal(err)
	}
	got := resp.GetInstalled()[0]
	if !got.GetActive() || got.GetMatchScore() != 15 || got.GetMatchMin() != 9 || resp.GetPinnedKeyId() == "" {
		t.Fatalf("installed = %v (pinned %q)", got, resp.GetPinnedKeyId())
	}
	if !strings.Contains(strings.Join(got.GetNotes(), " "), "renewal") {
		t.Errorf("expected a note that renewal isn't enforced yet: %v", got.GetNotes())
	}
	if _, err := install(c, lic, ""); err != nil {
		t.Errorf("identical re-install after pinning: %v", err)
	}
	tampered := bytes.Replace(lic, []byte(`"count": 5`), []byte(`"count": 50`), 1)
	if _, err := install(c, tampered, ""); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("tampered license: %v", err)
	}

	// A replacement license supersedes the first one.
	lic2, second := v.issue(act.GetRequest(), "cust-1", spec+"supersedes: ["+first.LicenseID+"]\n")
	if _, err := install(c, lic2, ""); err != nil {
		t.Fatal(err)
	}
	all := listLicenses(t, c)
	if a := all[first.LicenseID]; a.GetActive() || a.GetSupersededBy() != second.LicenseID {
		t.Errorf("first license after replacement = %v", a)
	}
	if b := all[second.LicenseID]; !b.GetActive() {
		t.Errorf("replacement license = %v", b)
	}

	// A license issued for a different server's instance key is refused.
	other := testConfig(t)
	startWith(t, Options{Config: other, Host: fixtureHost(t, "x86-baremetal-nvme"), Now: clock(issueTime)})
	foreign, _ := v.issue(activate(t, adminclient.New(other.AdminSocket)), "cust-1", spec)
	if _, err := install(c, foreign, ""); connect.CodeOf(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), "another leaseholdd instance") {
		t.Errorf("license for another instance: %v", err)
	}
}

func TestHardwareChangeAndTime(t *testing.T) {
	v := newVendor(t)
	cfg := testConfig(t)
	stop := startWith(t, Options{Config: cfg, Host: fixtureHost(t, "x86-baremetal-nvme"), Now: clock(issueTime)})
	c := adminclient.New(cfg.AdminSocket)
	lic, l := v.issue(activate(t, c), "cust-1", spec)
	if _, err := install(c, lic, v.pub("cust-1")); err != nil {
		t.Fatal(err)
	}
	stop()

	// Same data directory (instance key, licenses) on different hardware.
	startWith(t, Options{Config: cfg, Host: fixtureHost(t, "x86-sata-lvm-luks"), Now: clock(issueTime)})
	st := listLicenses(t, c)[l.LicenseID]
	if st.GetActive() || !strings.Contains(st.GetInactiveReason(), "host fingerprint does not match") {
		t.Errorf("license on different hardware = %v", st)
	}
	_ = v
}

func TestTimeWindow(t *testing.T) {
	v := newVendor(t)
	for name, tc := range map[string]struct {
		now  time.Time
		want string
	}{
		"expired":     {issueTime.AddDate(2, 0, 0), "expired"},
		"not yet":     {issueTime.Add(-time.Hour), "not yet valid"},
		"just inside": {issueTime.AddDate(0, 0, 364), ""},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := testConfig(t)
			startWith(t, Options{Config: cfg, Host: fixtureHost(t, "x86-baremetal-nvme"), Now: clock(tc.now)})
			c := adminclient.New(cfg.AdminSocket)
			lic, _ := v.issue(activate(t, c), "cust-1", spec)
			resp, err := install(c, lic, v.pub("cust-1"))
			if err != nil {
				t.Fatal(err)
			}
			st := resp.GetInstalled()[0]
			if (tc.want == "") != st.GetActive() || !strings.Contains(st.GetInactiveReason(), tc.want) {
				t.Errorf("status = %v, want reason containing %q", st, tc.want)
			}
		})
	}
}

func TestVendorBuildKeys(t *testing.T) {
	v := newVendor(t)
	cfg := testConfig(t)
	startWith(t, Options{Config: cfg, Host: fixtureHost(t, "x86-baremetal-nvme"), Now: clock(issueTime),
		VendorKeys: []string{v.pub("cust-1")}})
	c := adminclient.New(cfg.AdminSocket)
	lic, _ := v.issue(activate(t, c), "cust-1", spec)
	if _, err := install(c, lic, v.pub("cust-1")); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("--vendor-key on a vendor build: %v", err)
	}
	if resp, err := install(c, lic, ""); err != nil || !resp.GetInstalled()[0].GetActive() {
		t.Errorf("install on a vendor build: %v, %v", resp, err)
	}
	// Another customer's license can't be installed on this customer's build.
	otherLic, _ := v.issue(activate(t, c), "cust-2", spec)
	if _, err := install(c, otherLic, ""); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("another customer's license on this build: %v", err)
	}
}

func TestActivationRefusedInContainer(t *testing.T) {
	cfg := testConfig(t)
	startWith(t, Options{Config: cfg, Host: fixtureHost(t, "docker")})
	_, err := adminclient.New(cfg.AdminSocket).GenerateActivation(context.Background(), &adminv1.GenerateActivationRequest{})
	if connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "container") {
		t.Errorf("activation in a container: %v", err)
	}
}

func status(t *testing.T, c adminv1alphaconnect.AdminServiceClient) *adminv1.StatusResponse {
	t.Helper()
	st, err := c.Status(context.Background(), &adminv1.StatusRequest{})
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestInstallResealsToLicenseBinding(t *testing.T) {
	v := newVendor(t)
	cfg := testConfig(t)
	startWith(t, Options{Config: cfg, Host: fixtureHost(t, "x86-baremetal-nvme"), Now: clock(issueTime)})
	c := adminclient.New(cfg.AdminSocket)
	ks := &instancekey.SealedStore{Dir: cfg.DataDir, Vendor: "acme"}
	if _, p, err := ks.Binding(context.Background()); err != nil || p.MinScore != 9 {
		t.Fatalf("initial seal policy = %+v, %v; want the default min 9", p, err)
	}
	// The vendor chose a more lenient policy than the default for this customer.
	lic, _ := v.issue(activate(t, c), "cust-1", spec+"policy: {min_score: 7}\n")
	resp, err := install(c, lic, v.pub("cust-1"))
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range resp.GetInstalled()[0].GetNotes() {
		if strings.Contains(n, "resealed") || strings.Contains(n, "could not") {
			t.Errorf("unexpected reseal note: %s", n)
		}
	}
	if _, p, err := ks.Binding(context.Background()); err != nil || p.MinScore != 7 || !p.RequireStrong {
		t.Errorf("seal policy after install = %+v, %v; want min 7 with strong", p, err)
	}
	if st := status(t, c); !st.GetInstanceKeyUnlocks() || !strings.Contains(st.GetInstanceKeyStorage(), "sealed") {
		t.Errorf("status after reseal = %v", st)
	}
}

func TestSealedKeyAcrossHostsAndBuilds(t *testing.T) {
	cfg := testConfig(t)
	vendorSecret := bytes.Repeat([]byte{42}, 32)
	stop := startWith(t, Options{Config: cfg, Host: fixtureHost(t, "x86-baremetal-nvme"), SealSecret: vendorSecret})
	c := adminclient.New(cfg.AdminSocket)
	if st := status(t, c); !st.GetInstanceKeyUnlocks() || !strings.Contains(st.GetInstanceKeyStorage(), "vendor secret") {
		t.Fatalf("vendor build status = %v", st)
	}
	stop()

	// The data directory moved to other hardware: the key doesn't unlock there.
	stop = startWith(t, Options{Config: cfg, Host: fixtureHost(t, "x86-sata-lvm-luks"), SealSecret: vendorSecret})
	if st := status(t, c); st.GetInstanceKeyUnlocks() || !strings.Contains(st.GetInstanceKeyProblem(), "cannot unseal") {
		t.Errorf("status on other hardware = %v", st)
	}
	if _, err := c.GenerateActivation(context.Background(), &adminv1.GenerateActivationRequest{}); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("activation on other hardware: %v", err)
	}
	stop()

	// The open-source reference build on the original hardware: wrong sealing secret.
	startWith(t, Options{Config: cfg, Host: fixtureHost(t, "x86-baremetal-nvme")})
	if st := status(t, c); st.GetInstanceKeyUnlocks() || !strings.Contains(st.GetInstanceKeyProblem(), "different sealing secret") {
		t.Errorf("status under the reference build = %v", st)
	}
}

func TestNoInstanceKeyInContainer(t *testing.T) {
	cfg := testConfig(t)
	startWith(t, Options{Config: cfg, Host: fixtureHost(t, "docker")})
	c := adminclient.New(cfg.AdminSocket)
	st := status(t, c)
	if st.GetInstanceKeyId() != "" || st.GetInstanceKeyUnlocks() || !strings.Contains(st.GetInstanceKeyProblem(), "container") {
		t.Errorf("status in a container = %v", st)
	}
	if _, err := install(c, []byte("x"), ""); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("install without an instance key: %v", err)
	}
}
