// SPDX-License-Identifier: Apache-2.0

// Package session implements session certificates (docs/design/instance-key.md §5).
//
// The instance key is unsealed briefly, about once a day, to sign a certificate for an
// in-memory session key and the server's TLS key; then it's wiped. Lease tokens are
// signed by the session key. A client verifies:
//
//	vendor key → license → instance key → session certificate → lease token
//	                                           └── tls_spki_sha256 == TLS peer key
package session

import (
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/mimirsoft/leasehold/pkg/license"
	"github.com/mimirsoft/leasehold/pkg/sigdoc"
)

// Domain separates session certificate signatures from all other Leasehold signatures.
const Domain = "leasehold-session-v1"

// FormatVersion is the certificate format this package reads and writes.
const FormatVersion = 1

// MaxLifetime bounds a certificate's validity window. Verifiers reject longer ones, so
// a stolen instance key can't mint long-lived session keys unnoticed.
const MaxLifetime = 48 * time.Hour

// Errors returned by Verify.
var (
	ErrExpired     = errors.New("session: certificate expired")
	ErrNotYetValid = errors.New("session: certificate not yet valid")
	ErrInvalid     = errors.New("session: invalid certificate")
	ErrTLSMismatch = errors.New("session: TLS key is not the one this certificate names")
)

// Certificate is the signed payload.
type Certificate struct {
	FormatVersion int    `json:"format_version"`
	Vendor        string `json:"vendor"`
	// InstanceKeyID is the id of the instance key that signed this certificate.
	InstanceKeyID string `json:"instance_key_id"`
	// SessionKey signs lease tokens while the certificate is valid.
	SessionKey license.PublicKey `json:"session_key"`
	// TLSSPKISHA256 is base64url(SHA-256(DER SubjectPublicKeyInfo)) of the TLS key.
	TLSSPKISHA256 string       `json:"tls_spki_sha256"`
	NotBefore     license.Time `json:"not_before"`
	NotAfter      license.Time `json:"not_after"`
	// BootNonce is random per daemon start (fork detection, design §8.2).
	BootNonce string `json:"boot_nonce"`
	// ChainSeq is the event-chain position when the certificate was issued (task 9).
	ChainSeq uint64 `json:"chain_seq"`
}

var nonceRe = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)

// Validate checks the certificate's fields, independent of time.
func (c *Certificate) Validate() error {
	var problems []string
	add := func(ok bool, msg string) {
		if !ok {
			problems = append(problems, msg)
		}
	}
	add(c.FormatVersion == FormatVersion, "unsupported format_version")
	add(c.Vendor != "", "vendor missing")
	add(len(c.InstanceKeyID) == 16, "instance_key_id malformed")
	add(c.SessionKey.Alg == license.AlgEd25519 && c.SessionKey.Validate() == nil, "session_key must be a valid Ed25519 key")
	spki, err := base64.RawURLEncoding.DecodeString(c.TLSSPKISHA256)
	add(err == nil && len(spki) == sha256.Size, "tls_spki_sha256 malformed")
	add(nonceRe.MatchString(c.BootNonce), "boot_nonce malformed")
	add(c.NotAfter.After(c.NotBefore.Time), "not_after must be after not_before")
	add(c.NotAfter.Sub(c.NotBefore.Time) <= MaxLifetime, "validity longer than the maximum")
	if len(problems) > 0 {
		return fmt.Errorf("%w: %v", ErrInvalid, problems)
	}
	return nil
}

// SPKIHash returns the value for TLSSPKISHA256 for a TLS public key.
func SPKIHash(pub crypto.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// Issue signs c with the instance key.
func Issue(c *Certificate, instance crypto.Signer) (*sigdoc.Document, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	pub, err := license.PublicKeyOf(instance)
	if err != nil {
		return nil, err
	}
	if pub.ID() != c.InstanceKeyID {
		return nil, fmt.Errorf("%w: signer is not instance key %s", ErrInvalid, c.InstanceKeyID)
	}
	return sigdoc.Sign(c, Domain, instance)
}

// Verify checks a session certificate against the instance key named in a verified
// license, and its validity at now. skew is the clock difference to tolerate between
// the verifier and the server (design §5.4: default 24 h for clients).
func Verify(doc *sigdoc.Document, instanceKey license.PublicKey, now time.Time, skew time.Duration) (*Certificate, error) {
	c, err := VerifySignature(doc, instanceKey)
	if err != nil {
		return nil, err
	}
	if now.Add(skew).Before(c.NotBefore.Time) {
		return nil, fmt.Errorf("%w until %s", ErrNotYetValid, c.NotBefore.Format(license.TimeLayout))
	}
	if now.Add(-skew).After(c.NotAfter.Time) {
		return nil, fmt.Errorf("%w at %s", ErrExpired, c.NotAfter.Format(license.TimeLayout))
	}
	return c, nil
}

// VerifySignature checks that doc is a well-formed certificate signed by instanceKey,
// at any time. It's for evidence: a server checking a certificate it issued in the
// past (fork detection, design §8.2), never for trusting a server now.
func VerifySignature(doc *sigdoc.Document, instanceKey license.PublicKey) (*Certificate, error) {
	var c Certificate
	if err := doc.Verify(Domain, instanceKey, &c); err != nil {
		return nil, err
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if c.InstanceKeyID != instanceKey.ID() {
		return nil, fmt.Errorf("%w: names instance key %s, expected %s", ErrInvalid, c.InstanceKeyID, instanceKey.ID())
	}
	return &c, nil
}

// CheckTLS reports whether the TLS peer's public key is the one c names (design §7 step 4).
func (c *Certificate) CheckTLS(peer crypto.PublicKey) error {
	h, err := SPKIHash(peer)
	if err != nil {
		return err
	}
	if h != c.TLSSPKISHA256 {
		return ErrTLSMismatch
	}
	return nil
}
