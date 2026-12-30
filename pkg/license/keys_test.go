// SPDX-License-Identifier: Apache-2.0

package license

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"
)

func TestSignWithVerify(t *testing.T) {
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("leasehold-test\x00payload")
	for name, signer := range map[string]crypto.Signer{"ed25519": vendorPriv, "p256": p256} {
		t.Run(name, func(t *testing.T) {
			pub, err := PublicKeyOf(signer)
			if err != nil {
				t.Fatal(err)
			}
			if err := pub.Validate(); err != nil {
				t.Fatal(err)
			}
			alg, sig, err := SignWith(signer, msg)
			if err != nil || alg != pub.Alg {
				t.Fatalf("SignWith = %s, %v", alg, err)
			}
			if err := pub.Verify(msg, sig); err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if err := pub.Verify(append(msg, 'x'), sig); !errors.Is(err, ErrBadSignature) {
				t.Errorf("Verify(altered msg) = %v", err)
			}
			sig[0] ^= 1
			if err := pub.Verify(msg, sig); !errors.Is(err, ErrBadSignature) {
				t.Errorf("Verify(altered sig) = %v", err)
			}
			if err := pub.Verify(msg, sig[:10]); !errors.Is(err, ErrBadSignature) {
				t.Errorf("Verify(short sig) = %v", err)
			}
		})
	}
	if _, err := PublicKeyOf(p384); err == nil {
		t.Error("PublicKeyOf accepted a P-384 key")
	}
	if _, _, err := SignWith(p384, msg); err == nil {
		t.Error("SignWith accepted a P-384 key")
	}
}

func TestPublicKeyID(t *testing.T) {
	k := Ed25519Key(vendorPub)
	if k.ID() != KeyID(vendorPub) {
		t.Errorf("ID() = %s, KeyID = %s", k.ID(), KeyID(vendorPub))
	}
	if !k.Equal(Ed25519Key(vendorPub)) || k.Equal(Ed25519Key(instancePub)) {
		t.Error("Equal is wrong")
	}
	if (PublicKey{Alg: AlgEd25519, Key: "!!"}).Equal(PublicKey{Alg: AlgEd25519, Key: "!!"}) {
		t.Error("invalid keys must not compare equal")
	}
	if id := (PublicKey{}).ID(); id != "" {
		t.Errorf("empty key has id %q", id)
	}
	if (PublicKey{}).Equal(PublicKey{}) {
		t.Error("empty keys must not compare equal")
	}
}
