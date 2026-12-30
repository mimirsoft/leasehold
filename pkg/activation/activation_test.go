// SPDX-License-Identifier: Apache-2.0

package activation

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/mimirsoft/leasehold/pkg/hostid"
	"github.com/mimirsoft/leasehold/pkg/license"
)

var now = time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

func fingerprint() *hostid.Fingerprint {
	return &hostid.Fingerprint{
		Components: []hostid.Component{
			{Kind: hostid.KindSMBIOSUUID, Value: "4c4c4544-0042-3510-8051-b4c04f4d3633"},
			{Kind: hostid.KindDiskSerial, Value: "S4EWNX0R123456"},
		},
		Platform: hostid.Platform{Arch: "amd64", Kernel: "6.8.0", Virtualization: hostid.VirtNone, Privileged: true},
	}
}

func newRequest(t *testing.T, signer crypto.Signer) *Request {
	t.Helper()
	key, err := license.PublicKeyOf(signer)
	if err != nil {
		t.Fatal(err)
	}
	return New("01JG000000000000000000000A", "acme", key, fingerprint(), "leaseholdd/test", now)
}

func TestSignParse(t *testing.T) {
	edKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, 32))
	pKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, signer := range map[string]crypto.Signer{"ed25519": edKey, "p256 (TPM-style)": pKey} {
		t.Run(name, func(t *testing.T) {
			req := newRequest(t, signer)
			data, err := Sign(req, signer)
			if err != nil {
				t.Fatal(err)
			}
			got, err := Parse(append([]byte("from server 7\r\n"), bytes.ReplaceAll(data, []byte("\n"), []byte("\r\n"))...))
			if err != nil {
				t.Fatalf("Parse: %v\n%s", err, data)
			}
			if !got.InstanceKey.Equal(req.InstanceKey) || len(got.HostID.Components) != 2 || got.Platform.Arch != "amd64" {
				t.Errorf("round trip mismatch: %+v", got)
			}
			if got.HostID.Components[0].Hash != hostid.Hash("acme", got.HostID.Components[0].Kind, map[string]string{
				hostid.KindDiskSerial: "S4EWNX0R123456", hostid.KindSMBIOSUUID: "4c4c4544-0042-3510-8051-b4c04f4d3633",
			}[got.HostID.Components[0].Kind]) {
				t.Error("components not hashed for the request's vendor")
			}
		})
	}
}

func TestRejects(t *testing.T) {
	signer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, 32))
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{6}, 32))
	valid, err := Sign(newRequest(t, signer), signer)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := Sign(newRequest(t, signer), other); !errors.Is(err, license.ErrInvalid) {
		t.Errorf("Sign with a different key = %v, want ErrInvalid", err)
	}

	// Someone swaps in their own instance key but can't re-sign with the original.
	otherKey, _ := license.PublicKeyOf(other)
	swapped := bytes.Replace(valid, []byte(newRequest(t, signer).InstanceKey.Key), []byte(otherKey.Key), 1)

	tests := []struct {
		name string
		data []byte
		want error
	}{
		{"tampered component", bytes.Replace(valid, []byte(`"kind": "disk-serial"`), []byte(`"kind": "machine-id"`), 1), license.ErrBadSignature},
		{"instance key swapped", swapped, license.ErrBadSignature},
		{"two requests", append(append([]byte{}, valid...), valid...), license.ErrMalformed},
		{"not a request", []byte("hello"), license.ErrMalformed},
		{"license file", []byte(license.BeginLicense + "\n{}\n"), license.ErrMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Parse(tt.data); !errors.Is(err, tt.want) {
				t.Errorf("Parse = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestValidate(t *testing.T) {
	signer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, 32))
	for name, mutate := range map[string]func(*Request){
		"vendor":      func(r *Request) { r.Vendor = "ACME" },
		"request id":  func(r *Request) { r.RequestID = "" },
		"no time":     func(r *Request) { r.CreatedAt = license.Time{} },
		"key":         func(r *Request) { r.InstanceKey.Alg = "rsa" },
		"scheme":      func(r *Request) { r.HostID.Scheme = "lh2" },
		"bad hash":    func(r *Request) { r.HostID.Components[0].Hash = "x" },
		"bad version": func(r *Request) { r.FormatVersion = 2 },
	} {
		r := newRequest(t, signer)
		mutate(r)
		if err := r.Validate(); err == nil {
			t.Errorf("%s: Validate accepted", name)
		}
	}
}
