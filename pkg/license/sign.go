// SPDX-License-Identifier: Apache-2.0

package license

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/mimirsoft/leasehold/pkg/jcs"
)

// Errors returned by this package. Returned errors wrap one of these; test with errors.Is.
var (
	ErrMalformed          = errors.New("license: malformed")
	ErrUnsupportedAlg     = errors.New("license: unsupported algorithm")
	ErrUnknownKey         = errors.New("license: signed by an untrusted key")
	ErrBadSignature       = errors.New("license: signature verification failed")
	ErrUnsupportedVersion = errors.New("license: unsupported format_version")
	ErrInvalid            = errors.New("license: invalid")
)

// signingDomain separates license signatures from every other Leasehold signature (spec §3).
const signingDomain = "leasehold-license-v1"

// PublicKeyPrefix prefixes the text form of a vendor public key, e.g. as embedded in apps.
const PublicKeyPrefix = "lhpub1:"

// KeyID returns the key-id of a vendor public key: the first 8 bytes of its SHA-256, in hex.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// EncodePublicKey returns the "lhpub1:<base64>" text form of a vendor public key.
func EncodePublicKey(pub ed25519.PublicKey) string {
	return PublicKeyPrefix + base64.StdEncoding.EncodeToString(pub)
}

// ParsePublicKey parses the text form produced by EncodePublicKey.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(s), PublicKeyPrefix)
	if !ok {
		return nil, fmt.Errorf("license: public key must start with %q", PublicKeyPrefix)
	}
	raw, err := base64.StdEncoding.DecodeString(rest)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("license: public key must be 32 bytes of standard base64")
	}
	return ed25519.PublicKey(raw), nil
}

// KeyRing is the set of vendor public keys a verifier trusts, indexed by key-id.
type KeyRing struct {
	keys map[string]ed25519.PublicKey
}

// NewKeyRing returns a KeyRing trusting the given keys.
func NewKeyRing(keys ...ed25519.PublicKey) (*KeyRing, error) {
	r := &KeyRing{keys: map[string]ed25519.PublicKey{}}
	for _, k := range keys {
		if len(k) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("license: public key must be %d bytes", ed25519.PublicKeySize)
		}
		r.keys[KeyID(k)] = k
	}
	return r, nil
}

// Sign validates l and returns a license block signed with priv.
func Sign(l *License, priv ed25519.PrivateKey) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("license: invalid ed25519 private key")
	}
	if err := l.Validate(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(l)
	if err != nil {
		return nil, fmt.Errorf("license: marshal: %w", err)
	}
	return signPayload(raw, priv)
}

// signPayload canonicalizes raw JSON, signs it, and renders a block. It does no schema
// validation, which lets tests produce signed-but-invalid vectors.
func signPayload(raw []byte, priv ed25519.PrivateKey) ([]byte, error) {
	canonical, err := jcs.Transform(raw)
	if err != nil {
		return nil, fmt.Errorf("license: canonicalize: %w", err)
	}
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, canonical, "", "  "); err != nil {
		return nil, fmt.Errorf("license: indent: %w", err)
	}
	sig := ed25519.Sign(priv, signingInput(canonical))
	pub, _ := priv.Public().(ed25519.PublicKey)
	return formatBlock(pretty.Bytes(), KeyID(pub), sig), nil
}

func signingInput(canonical []byte) []byte {
	in := make([]byte, 0, len(signingDomain)+1+len(canonical))
	in = append(in, signingDomain...)
	in = append(in, 0)
	return append(in, canonical...)
}

// Verified is a license whose signature and schema have been checked.
type Verified struct {
	License *License
	// KeyID identifies the vendor key that signed it.
	KeyID string
	// Canonical is the exact signed payload (without the domain prefix).
	Canonical []byte
}

// Verify checks a block's signature against ring and, only then, decodes and validates
// its payload (spec §7 steps 2-4). Time, binding, and renewal checks are separate.
func Verify(b Block, ring *KeyRing) (*Verified, error) {
	if b.Alg != AlgEd25519 {
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedAlg, b.Alg)
	}
	pub, ok := ring.keys[b.KeyID]
	if !ok {
		return nil, fmt.Errorf("%w: key-id %s", ErrUnknownKey, b.KeyID)
	}
	if len(b.Signature) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: wrong signature length", ErrBadSignature)
	}
	value, err := jcs.Parse(b.Payload)
	if err != nil {
		return nil, fmt.Errorf("%w: payload: %w", ErrMalformed, err)
	}
	canonical, err := jcs.Encode(value)
	if err != nil {
		return nil, fmt.Errorf("%w: payload: %w", ErrMalformed, err)
	}
	if !ed25519.Verify(pub, signingInput(canonical), b.Signature) {
		return nil, ErrBadSignature
	}

	// Signature is valid; from here on the payload is trusted vendor input, but it must
	// still be well-formed for this implementation.
	obj, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: payload is not a JSON object", ErrInvalid)
	}
	// Check the version before decoding, so a future format fails as "unsupported"
	// rather than as a confusing schema error.
	if fv, _ := obj["format_version"].(int64); fv != FormatVersion {
		return nil, fmt.Errorf("%w: %v", ErrUnsupportedVersion, obj["format_version"])
	}
	if err := checkKeyCase(obj, false); err != nil {
		return nil, err
	}
	var l License
	if err := json.Unmarshal(canonical, &l); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if err := l.Validate(); err != nil {
		return nil, err
	}
	return &Verified{License: &l, KeyID: b.KeyID, Canonical: canonical}, nil
}

var schemaKeyRe = regexp.MustCompile(`^[a-z0-9_]+$`)

// checkKeyCase requires lowercase snake_case keys in every schema-defined object.
// encoding/json matches field names case-insensitively, so without this a payload
// holding both "count" and "Count" could be read differently by other implementations.
// The free-form "metadata" and "attributes" maps are exempt.
func checkKeyCase(v any, freeForm bool) error {
	switch v := v.(type) {
	case map[string]any:
		for k, child := range v {
			if !freeForm && !schemaKeyRe.MatchString(k) {
				return fmt.Errorf("%w: key %q is not lowercase snake_case", ErrInvalid, k)
			}
			if err := checkKeyCase(child, k == "metadata" || k == "attributes"); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range v {
			if err := checkKeyCase(child, false); err != nil {
				return err
			}
		}
	}
	return nil
}
