// SPDX-License-Identifier: Apache-2.0

package issue

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mimirsoft/leasehold/pkg/activation"
	"github.com/mimirsoft/leasehold/pkg/hostid"
	"github.com/mimirsoft/leasehold/pkg/license"
)

var now = time.Date(2027, 3, 1, 9, 30, 0, 0, time.UTC)

func request(virt, container string, kinds ...string) *activation.Request {
	fp := &hostid.Fingerprint{Platform: hostid.Platform{Arch: "amd64", Virtualization: virt, Container: container, Privileged: true}}
	for i, k := range kinds {
		fp.Components = append(fp.Components, hostid.Component{Kind: k, Value: k + string(rune('a'+i))})
	}
	inst := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32)).Public().(ed25519.PublicKey)
	return activation.New("01JREQ", "acme", license.Ed25519Key(inst), fp, "test", now)
}

func params(t *testing.T, spec string, req *activation.Request) Params {
	t.Helper()
	s, err := ParseSpec(strings.NewReader(spec))
	if err != nil {
		t.Fatal(err)
	}
	renewal := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, 32)).Public().(ed25519.PublicKey)
	return Params{Vendor: "acme", CustomerID: "cust-1234", Spec: s, Request: req, RenewalKey: license.Ed25519Key(renewal), Now: now}
}

var strongHost = []string{hostid.KindSMBIOSUUID, hostid.KindDiskSerial, hostid.KindMachineID, hostid.KindMAC}

func TestBuildExample(t *testing.T) {
	p := params(t, string(Example()), request(hostid.VirtNone, "", strongHost...))
	l, warnings, err := Build(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Errorf("unexpected warnings: %q", warnings)
	}
	if l.Customer.ID != "cust-1234" || l.Product != "solver" || len(l.LicenseID) != 26 {
		t.Errorf("identity fields: %+v", l)
	}
	if !l.Binding.InstanceKey.Equal(p.Request.InstanceKey) || len(l.Binding.HostID.Components) != 4 {
		t.Error("binding not taken from the request")
	}
	// 4 + 3 + 2 + 1 = 10 -> ceil(6.0) = 6, strong required, VMs allowed.
	if got := l.Binding.HostID.Policy; got != (license.MatchPolicy{MinScore: 6, RequireStrong: true, AllowVirtual: true}) {
		t.Errorf("policy = %+v", got)
	}
	if l.Renewal == nil || l.Renewal.PeriodDays != 30 || !l.Renewal.RenewalKey.Equal(p.RenewalKey) {
		t.Errorf("renewal = %+v", l.Renewal)
	}
	if want := now.AddDate(0, 0, 365); !l.NotAfter.Equal(want) || !l.NotBefore.Equal(now) {
		t.Errorf("window = %v .. %v", l.NotBefore, l.NotAfter)
	}
	if l.Binding.OnFork != license.OnForkWarn || l.Features[0].DupGroup != license.DupGroupUserHost {
		t.Error("on_fork or dup_group not applied")
	}
}

func TestBuildChecks(t *testing.T) {
	tests := []struct {
		name    string
		spec    string
		req     *activation.Request
		weakOK  bool
		wantErr error
		warn    string
	}{
		{"container refused", "product: solver\nfeatures: [{name: f, count: 1}]", request(hostid.VirtNone, "docker", strongHost...), false, ErrContainer, ""},
		{"vm allowed with warning", "product: solver\nfeatures: [{name: f, count: 1}]", request(hostid.VirtVMware, "", strongHost...), false, nil, "virtual machine"},
		{"vm denied by spec", "product: solver\npolicy: {allow_virtual: false}\nfeatures: [{name: f, count: 1}]", request(hostid.VirtKVM, "", strongHost...), false, ErrVirtual, ""},
		{"weak refused", "product: solver\nfeatures: [{name: f, count: 1}]", request(hostid.VirtKVM, "", hostid.KindMachineID, hostid.KindVolumeUUID), false, ErrWeak, ""},
		{"weak allowed", "product: solver\nfeatures: [{name: f, count: 1}]", request(hostid.VirtKVM, "", hostid.KindMachineID), true, nil, "weak binding"},
		{"no components", "product: solver\nfeatures: [{name: f, count: 1}]", request(hostid.VirtNone, ""), true, ErrNoComponent, ""},
		{"renewal disabled", "product: solver\nrenewal_period_days: 0\nfeatures: [{name: f, count: 1}]", request(hostid.VirtNone, "", strongHost...), false, nil, "no renewal"},
		{"perpetual", "product: solver\nfeatures: [{name: f, count: 1}]", request(hostid.VirtNone, "", strongHost...), false, nil, "perpetual"},
		{"invalid feature", "product: solver\nfeatures: [{name: BAD NAME, count: 1}]", request(hostid.VirtNone, "", strongHost...), false, license.ErrInvalid, ""},
		{"both end dates", "product: solver\nterm_days: 30\nnot_after: 2027-12-31T00:00:00Z\nfeatures: [{name: f, count: 1}]", request(hostid.VirtNone, "", strongHost...), false, errors.New("any"), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := params(t, tt.spec, tt.req)
			p.AllowWeak = tt.weakOK
			_, warnings, err := Build(p)
			switch {
			case tt.wantErr == nil && err != nil:
				t.Fatalf("Build: %v", err)
			case tt.wantErr != nil && err == nil:
				t.Fatalf("Build succeeded, want %v", tt.wantErr)
			case tt.wantErr != nil && tt.wantErr.Error() != "any" && !errors.Is(err, tt.wantErr):
				t.Fatalf("Build = %v, want %v", err, tt.wantErr)
			}
			if tt.warn != "" && !strings.Contains(strings.Join(warnings, "|"), tt.warn) {
				t.Errorf("warnings %q lack %q", warnings, tt.warn)
			}
		})
	}
}

func TestBuildVendorMismatch(t *testing.T) {
	p := params(t, string(Example()), request(hostid.VirtNone, "", strongHost...))
	p.Vendor = "other"
	if _, _, err := Build(p); !errors.Is(err, ErrVendor) {
		t.Errorf("Build = %v, want ErrVendor", err)
	}
}

func TestParseSpecRejectsUnknownFields(t *testing.T) {
	if _, err := ParseSpec(strings.NewReader("product: solver\nfeatuers: []\n")); err == nil {
		t.Error("typo'd field accepted")
	}
}
