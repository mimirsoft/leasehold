// SPDX-License-Identifier: Apache-2.0

// Package sigdoc implements Leasehold's signed documents for the wire: a canonical
// JSON payload (RFC 8785) with a detached signature over a per-type domain prefix.
// Session certificates and lease tokens use it; licenses and activation requests use
// the same construction inside a text envelope (internal/armor).
//
// The payload is carried exactly as signed, so verifiers check the very bytes that
// were signed, and the bytes must already be canonical: two encodings of one value
// can't both be accepted.
package sigdoc

import (
	"bytes"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/mimirsoft/leasehold/pkg/jcs"
	"github.com/mimirsoft/leasehold/pkg/license"
)

// MaxPayload bounds payload size.
const MaxPayload = 64 * 1024

// Errors returned by Verify.
var (
	ErrMalformed    = errors.New("sigdoc: malformed document")
	ErrBadSignature = errors.New("sigdoc: signature verification failed")
	ErrWrongKey     = errors.New("sigdoc: signed by a different key")
)

// Document is a signed document. It corresponds to the protobuf SignedDocument.
type Document struct {
	// Payload is the canonical JSON exactly as signed.
	Payload []byte
	// Alg is "ed25519" or "ecdsa-p256".
	Alg string
	// KeyID is the signing key's id (license.PublicKey.ID).
	KeyID     string
	Signature []byte
}

// Sign canonicalizes v's JSON form and signs it under domain.
func Sign(v any, domain string, signer crypto.Signer) (*Document, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	canonical, err := jcs.Transform(raw)
	if err != nil {
		return nil, err
	}
	if len(canonical) > MaxPayload {
		return nil, fmt.Errorf("sigdoc: payload larger than %d bytes", MaxPayload)
	}
	pub, err := license.PublicKeyOf(signer)
	if err != nil {
		return nil, err
	}
	alg, sig, err := license.SignWith(signer, signingInput(domain, canonical))
	if err != nil {
		return nil, err
	}
	return &Document{Payload: canonical, Alg: alg, KeyID: pub.ID(), Signature: sig}, nil
}

// Verify checks that d was signed by key under domain, then decodes the payload into
// v. Every object key in the payload must be lowercase snake_case, except inside the
// values of the named free-form keys.
func (d *Document) Verify(domain string, key license.PublicKey, v any, freeForm ...string) error {
	if d == nil || len(d.Payload) == 0 || len(d.Payload) > MaxPayload {
		return fmt.Errorf("%w: missing or oversized payload", ErrMalformed)
	}
	if d.Alg != key.Alg || d.KeyID != key.ID() {
		return fmt.Errorf("%w: document names key %s (%s), expected %s (%s)", ErrWrongKey, d.KeyID, d.Alg, key.ID(), key.Alg)
	}
	value, err := jcs.Parse(d.Payload)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	canonical, err := jcs.Encode(value)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if !bytes.Equal(canonical, d.Payload) {
		return fmt.Errorf("%w: payload is not in canonical form", ErrMalformed)
	}
	if err := key.Verify(signingInput(domain, d.Payload), d.Signature); err != nil {
		return ErrBadSignature
	}
	if err := jcs.CheckSnakeCaseKeys(value, freeForm...); err != nil {
		return fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if err := json.Unmarshal(d.Payload, v); err != nil {
		return fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return nil
}

func signingInput(domain string, payload []byte) []byte {
	in := make([]byte, 0, len(domain)+1+len(payload))
	in = append(in, domain...)
	in = append(in, 0)
	return append(in, payload...)
}
