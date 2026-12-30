// SPDX-License-Identifier: Apache-2.0

package license

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
)

// Ed25519Key returns the PublicKey form of an Ed25519 key.
func Ed25519Key(pub ed25519.PublicKey) PublicKey {
	return PublicKey{Alg: AlgEd25519, Key: base64.StdEncoding.EncodeToString(pub)}
}

// ECDSAP256Key returns the PublicKey form of a P-256 key (uncompressed SEC1 point).
func ECDSAP256Key(pub *ecdsa.PublicKey) (PublicKey, error) {
	raw, err := pub.Bytes()
	if err != nil {
		return PublicKey{}, err
	}
	return PublicKey{Alg: AlgECDSAP256, Key: base64.StdEncoding.EncodeToString(raw)}, nil
}

// PublicKeyOf returns the PublicKey form of a signer's public key.
func PublicKeyOf(s crypto.Signer) (PublicKey, error) {
	switch pub := s.Public().(type) {
	case ed25519.PublicKey:
		return Ed25519Key(pub), nil
	case *ecdsa.PublicKey:
		if pub.Curve != elliptic.P256() {
			return PublicKey{}, errors.New("license: only P-256 ECDSA keys are supported")
		}
		return ECDSAP256Key(pub)
	default:
		return PublicKey{}, fmt.Errorf("license: unsupported key type %T", pub)
	}
}

// ID returns the key id: the first 8 bytes of SHA-256 over the raw key, in hex. For
// Ed25519 keys it equals KeyID. An empty or undecodable key has no id ("").
func (k PublicKey) ID() string {
	raw, err := base64.StdEncoding.DecodeString(k.Key)
	if err != nil || len(raw) == 0 {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}

// Equal reports whether two keys are the same algorithm and key.
func (k PublicKey) Equal(o PublicKey) bool {
	return k.Alg == o.Alg && k.ID() != "" && k.ID() == o.ID()
}

// Verify checks sig over msg. Ed25519 signs msg directly; ECDSA P-256 signs SHA-256(msg)
// and sig is the 64-byte r‖s concatenation (IEEE P1363), not ASN.1.
func (k PublicKey) Verify(msg, sig []byte) error {
	if err := k.Validate(); err != nil {
		return err
	}
	raw, _ := base64.StdEncoding.DecodeString(k.Key)
	switch k.Alg {
	case AlgEd25519:
		if len(sig) == ed25519.SignatureSize && ed25519.Verify(raw, msg, sig) {
			return nil
		}
	case AlgECDSAP256:
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
		if err != nil {
			return err
		}
		if len(sig) == 64 {
			r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
			digest := sha256.Sum256(msg)
			if ecdsa.Verify(pub, digest[:], r, s) {
				return nil
			}
		}
	}
	return ErrBadSignature
}

// SignWith signs msg with s in the format Verify expects and returns the algorithm name.
// s may be backed by hardware (for example a TPM-resident key).
func SignWith(s crypto.Signer, msg []byte) (string, []byte, error) {
	switch pub := s.Public().(type) {
	case ed25519.PublicKey:
		sig, err := s.Sign(rand.Reader, msg, crypto.Hash(0))
		return AlgEd25519, sig, err
	case *ecdsa.PublicKey:
		if pub.Curve != elliptic.P256() {
			return "", nil, errors.New("license: only P-256 ECDSA keys are supported")
		}
		digest := sha256.Sum256(msg)
		der, err := s.Sign(rand.Reader, digest[:], crypto.SHA256)
		if err != nil {
			return "", nil, err
		}
		var rs struct{ R, S *big.Int }
		if rest, err := asn1.Unmarshal(der, &rs); err != nil || len(rest) != 0 {
			return "", nil, errors.New("license: malformed ECDSA signature from signer")
		}
		sig := make([]byte, 64)
		rs.R.FillBytes(sig[:32])
		rs.S.FillBytes(sig[32:])
		return AlgECDSAP256, sig, nil
	default:
		return "", nil, fmt.Errorf("license: unsupported key type %T", pub)
	}
}
