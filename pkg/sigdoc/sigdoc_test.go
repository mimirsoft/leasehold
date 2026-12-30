// SPDX-License-Identifier: Apache-2.0

package sigdoc

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/mimirsoft/leasehold/pkg/license"
)

type payload struct {
	Name       string            `json:"name"`
	Count      int               `json:"count"`
	Attributes map[string]string `json:"attributes,omitempty"`
}

const domain = "leasehold-test-v1"

func TestSignVerify(t *testing.T) {
	ed := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for name, signer := range map[string]crypto.Signer{"ed25519": ed, "p256": p256} {
		t.Run(name, func(t *testing.T) {
			key, _ := license.PublicKeyOf(signer)
			doc, err := Sign(payload{Name: "x", Count: 2, Attributes: map[string]string{"Edition": "Pro"}}, domain, signer)
			if err != nil {
				t.Fatal(err)
			}
			if string(doc.Payload) != `{"attributes":{"Edition":"Pro"},"count":2,"name":"x"}` {
				t.Errorf("payload not canonical: %s", doc.Payload)
			}
			var got payload
			if err := doc.Verify(domain, key, &got, "attributes"); err != nil || got.Count != 2 {
				t.Fatalf("Verify = %+v, %v", got, err)
			}
			if err := doc.Verify("leasehold-other-v1", key, &got, "attributes"); !errors.Is(err, ErrBadSignature) {
				t.Errorf("wrong domain: %v", err)
			}
			if err := doc.Verify(domain, key, &got); !errors.Is(err, ErrMalformed) {
				t.Errorf("uppercase key outside the free-form list: %v", err)
			}
		})
	}
}

func TestVerifyRejects(t *testing.T) {
	signer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32))
	key, _ := license.PublicKeyOf(signer)
	otherKey, _ := license.PublicKeyOf(other)
	doc, err := Sign(payload{Name: "x", Count: 2}, domain, signer)
	if err != nil {
		t.Fatal(err)
	}
	mod := func(f func(*Document)) *Document {
		c := *doc
		c.Payload = bytes.Clone(doc.Payload)
		c.Signature = bytes.Clone(doc.Signature)
		f(&c)
		return &c
	}
	tests := []struct {
		name string
		doc  *Document
		key  license.PublicKey
		want error
	}{
		{"tampered", mod(func(d *Document) { d.Payload = bytes.Replace(d.Payload, []byte(`2`), []byte(`3`), 1) }), key, ErrBadSignature},
		{"non-canonical", mod(func(d *Document) { d.Payload = []byte(`{"name":"x","count":2}`) }), key, ErrMalformed},
		{"whitespace", mod(func(d *Document) { d.Payload = append([]byte(" "), d.Payload...) }), key, ErrMalformed},
		{"other key", doc, otherKey, ErrWrongKey},
		{"alg mismatch", mod(func(d *Document) { d.Alg = license.AlgECDSAP256 }), key, ErrWrongKey},
		{"bad signature", mod(func(d *Document) { d.Signature[0] ^= 1 }), key, ErrBadSignature},
		{"empty", &Document{}, key, ErrMalformed},
		{"nil", nil, key, ErrMalformed},
	}
	for _, tt := range tests {
		var got payload
		if err := tt.doc.Verify(domain, tt.key, &got); !errors.Is(err, tt.want) {
			t.Errorf("%s: %v, want %v", tt.name, err, tt.want)
		}
	}
}
