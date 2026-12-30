// SPDX-License-Identifier: Apache-2.0

// Package lease implements lease tokens (docs/design/phase1-server.md §5.3): the signed
// grant a client receives from Checkout and Heartbeat. Tokens are signed by the
// server's session key, which a session certificate ties to the instance key that the
// vendor certified in the license:
//
//	vendor key → license → instance key → session certificate → lease token
//
// Each token carries the server's event-chain position (§8.2). Clients keep the last
// token and the certificate that signed it, and present both as evidence with their
// next Checkout; see VerifyEvidence.
package lease

import (
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/mimirsoft/leasehold/pkg/license"
	"github.com/mimirsoft/leasehold/pkg/session"
	"github.com/mimirsoft/leasehold/pkg/sigdoc"
)

// Domain separates lease token signatures from all other Leasehold signatures.
const Domain = "leasehold-lease-v1"

// FormatVersion is the token format this package reads and writes.
const FormatVersion = 1

// ErrInvalid is returned for tokens that verify but are malformed.
var ErrInvalid = errors.New("lease: invalid token")

// Token is the signed payload.
type Token struct {
	FormatVersion int    `json:"format_version"`
	LeaseID       string `json:"lease_id"`
	// LicenseID is the license granting the seat at the time of issue.
	LicenseID string `json:"license_id"`
	Vendor    string `json:"vendor"`
	Product   string `json:"product"`
	Feature   string `json:"feature"`
	Count     int    `json:"count"`
	// Attributes are copied from the license's feature entry.
	Attributes map[string]string `json:"attributes,omitempty"`
	// ClientNonce is base64url of the nonce the client sent with Checkout.
	ClientNonce string       `json:"client_nonce"`
	IssuedAt    license.Time `json:"issued_at"`
	ExpiresAt   license.Time `json:"expires_at"`
	// HeartbeatInterval is how often, in seconds, the client should renew.
	HeartbeatInterval int `json:"heartbeat_interval"`
	// SessionKeyID names the session certificate whose key signed this token.
	SessionKeyID string `json:"session_key_id"`
	// Chain is the server's event-chain position when the token was issued: after the
	// grant for a new lease, the current head for a renewal.
	Chain ChainPosition `json:"chain"`
}

// ChainPosition is a point in a server's event chain.
type ChainPosition struct {
	Seq uint64 `json:"seq"`
	// Head is base64url (no padding) of the 32-byte SHA-256 head after event Seq.
	Head string `json:"head"`
}

// NewChainPosition encodes a position.
func NewChainPosition(seq uint64, head [sha256.Size]byte) ChainPosition {
	return ChainPosition{Seq: seq, Head: base64.RawURLEncoding.EncodeToString(head[:])}
}

// HeadBytes decodes Head.
func (p ChainPosition) HeadBytes() ([sha256.Size]byte, error) {
	var out [sha256.Size]byte
	b, err := base64.RawURLEncoding.DecodeString(p.Head)
	if err != nil || len(b) != sha256.Size {
		return out, fmt.Errorf("%w: chain head malformed", ErrInvalid)
	}
	copy(out[:], b)
	return out, nil
}

// EncodeNonce returns the token form of a client nonce.
func EncodeNonce(nonce []byte) string { return base64.RawURLEncoding.EncodeToString(nonce) }

// Issue signs t with the session key.
func Issue(t *Token, sessionKey crypto.Signer) (*sigdoc.Document, error) {
	if err := t.validate(); err != nil {
		return nil, err
	}
	return sigdoc.Sign(t, Domain, sessionKey)
}

// Verify checks a token against the session key from a verified session certificate
// and returns it. It does not check expiry or the nonce; callers compare those with
// what they expect.
func Verify(doc *sigdoc.Document, sessionKey license.PublicKey) (*Token, error) {
	var t Token
	if err := doc.Verify(Domain, sessionKey, &t, "attributes"); err != nil {
		return nil, err
	}
	if err := t.validate(); err != nil {
		return nil, err
	}
	if t.SessionKeyID != sessionKey.ID() {
		return nil, fmt.Errorf("%w: names session key %s, signed by %s", ErrInvalid, t.SessionKeyID, sessionKey.ID())
	}
	return &t, nil
}

func (t *Token) validate() error {
	switch {
	case t.FormatVersion != FormatVersion:
		return fmt.Errorf("%w: format_version %d", ErrInvalid, t.FormatVersion)
	case t.LeaseID == "" || t.LicenseID == "" || t.Vendor == "" || t.Product == "" || t.Feature == "":
		return fmt.Errorf("%w: missing identifiers", ErrInvalid)
	case t.Count < 1:
		return fmt.Errorf("%w: count %d", ErrInvalid, t.Count)
	case t.ClientNonce == "" || t.SessionKeyID == "":
		return fmt.Errorf("%w: missing nonce or session key id", ErrInvalid)
	case !t.ExpiresAt.After(t.IssuedAt.Time):
		return fmt.Errorf("%w: expires_at not after issued_at", ErrInvalid)
	case t.HeartbeatInterval < 1:
		return fmt.Errorf("%w: heartbeat_interval %d", ErrInvalid, t.HeartbeatInterval)
	case t.Chain.Seq < 1:
		return fmt.Errorf("%w: chain position missing", ErrInvalid)
	}
	_, err := t.Chain.HeadBytes()
	return err
}

// Evidence is a token a client received earlier, with the certificate that signed it.
type Evidence struct {
	Certificate *session.Certificate
	Token       *Token
}

// VerifyEvidence checks that a lease token and session certificate were produced by
// the holder of instanceKey, at any time in the past: the certificate must be signed
// by the instance key and the token by the certificate's session key. A server uses
// this to check what a client presents (fork and rollback detection, design §8.2).
// Expiry doesn't matter: an old genuine token is still evidence of what was said.
func VerifyEvidence(certDoc, tokenDoc *sigdoc.Document, instanceKey license.PublicKey) (*Evidence, error) {
	cert, err := session.VerifySignature(certDoc, instanceKey)
	if err != nil {
		return nil, err
	}
	tok, err := Verify(tokenDoc, cert.SessionKey)
	if err != nil {
		return nil, err
	}
	if tok.Vendor != cert.Vendor {
		return nil, fmt.Errorf("%w: token vendor %q, certificate vendor %q", ErrInvalid, tok.Vendor, cert.Vendor)
	}
	return &Evidence{Certificate: cert, Token: tok}, nil
}

// Remaining returns how long the token is valid at now (negative once expired).
func (t *Token) Remaining(now time.Time) time.Duration { return t.ExpiresAt.Sub(now) }
