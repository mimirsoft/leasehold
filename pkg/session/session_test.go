// SPDX-License-Identifier: Apache-2.0

package session

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/mimirsoft/leasehold/pkg/license"
	"github.com/mimirsoft/leasehold/pkg/sigdoc"
)

var (
	instance   = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	instPub, _ = license.PublicKeyOf(instance)
	start      = time.Date(2027, 3, 1, 9, 0, 0, 0, time.UTC)
)

func cert(t *testing.T) (*Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	sess := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32))
	tlsKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := SPKIHash(tlsKey.Public())
	if err != nil {
		t.Fatal(err)
	}
	return &Certificate{
		FormatVersion: 1, Vendor: "acme", InstanceKeyID: instPub.ID(),
		SessionKey:    license.Ed25519Key(sess.Public().(ed25519.PublicKey)),
		TLSSPKISHA256: spki, NotBefore: license.NewTime(start), NotAfter: license.NewTime(start.Add(24 * time.Hour)),
		BootNonce: "AAAAAAAAAAAAAAAAAAAAAA",
	}, tlsKey
}

func TestIssueVerify(t *testing.T) {
	c, tlsKey := cert(t)
	doc, err := Issue(c, instance)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Verify(doc, instPub, start.Add(time.Hour), 0)
	if err != nil {
		t.Fatal(err)
	}
	if !got.SessionKey.Equal(c.SessionKey) {
		t.Error("session key changed in transit")
	}
	if err := got.CheckTLS(tlsKey.Public()); err != nil {
		t.Errorf("CheckTLS(own key): %v", err)
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err := got.CheckTLS(other.Public()); !errors.Is(err, ErrTLSMismatch) {
		t.Errorf("CheckTLS(other key) = %v", err)
	}
}

func TestVerifyTime(t *testing.T) {
	c, _ := cert(t)
	doc, err := Issue(c, instance)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		now  time.Time
		skew time.Duration
		want error
	}{
		{"inside", start.Add(23 * time.Hour), 0, nil},
		{"expired", start.Add(25 * time.Hour), 0, ErrExpired},
		{"expired within skew", start.Add(25 * time.Hour), 2 * time.Hour, nil},
		{"early", start.Add(-time.Minute), 0, ErrNotYetValid},
		{"early within skew", start.Add(-time.Minute), time.Hour, nil},
	}
	for _, tt := range tests {
		if _, err := Verify(doc, instPub, tt.now, tt.skew); !errors.Is(err, tt.want) {
			t.Errorf("%s: %v, want %v", tt.name, err, tt.want)
		}
	}
}

func TestRejects(t *testing.T) {
	c, _ := cert(t)
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	if _, err := Issue(c, other); !errors.Is(err, ErrInvalid) {
		t.Errorf("Issue by a key that isn't the named instance key: %v", err)
	}
	doc, _ := Issue(c, instance)
	otherPub, _ := license.PublicKeyOf(other)
	if _, err := Verify(doc, otherPub, start, 0); !errors.Is(err, sigdoc.ErrWrongKey) {
		t.Errorf("Verify against another instance key: %v", err)
	}
	for name, mutate := range map[string]func(*Certificate){
		"long lifetime":  func(c *Certificate) { c.NotAfter = license.NewTime(start.Add(72 * time.Hour)) },
		"inverted":       func(c *Certificate) { c.NotAfter = c.NotBefore },
		"p256 session":   func(c *Certificate) { c.SessionKey.Alg = license.AlgECDSAP256 },
		"bad spki":       func(c *Certificate) { c.TLSSPKISHA256 = "short" },
		"bad nonce":      func(c *Certificate) { c.BootNonce = "x" },
		"format":         func(c *Certificate) { c.FormatVersion = 2 },
		"no vendor":      func(c *Certificate) { c.Vendor = "" },
		"bad instanceid": func(c *Certificate) { c.InstanceKeyID = "abc" },
	} {
		c, _ := cert(t)
		mutate(c)
		if err := c.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: Validate = %v", name, err)
		}
		// A certificate signed with invalid content (bypassing Issue) is also rejected.
		d, err := sigdoc.Sign(c, Domain, instance)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(d, instPub, start.Add(time.Hour), 0); err == nil {
			t.Errorf("%s: Verify accepted", name)
		}
	}
}
