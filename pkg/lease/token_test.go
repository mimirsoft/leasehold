// SPDX-License-Identifier: Apache-2.0

package lease

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/mimirsoft/leasehold/pkg/license"
	"github.com/mimirsoft/leasehold/pkg/session"
	"github.com/mimirsoft/leasehold/pkg/sigdoc"
)

func sample(keyID string) *Token {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	return &Token{
		FormatVersion: FormatVersion, LeaseID: "01JG0000000000000000000000", LicenseID: "lic-1",
		Vendor: "acme", Product: "solver", Feature: "solver-pro", Count: 1,
		Attributes:  map[string]string{"maxCores": "64"}, // free-form keys are allowed here
		ClientNonce: EncodeNonce([]byte("0123456789abcdef")),
		IssuedAt:    license.NewTime(now), ExpiresAt: license.NewTime(now.Add(5 * time.Minute)),
		HeartbeatInterval: 60, SessionKeyID: keyID,
		Chain: NewChainPosition(7, [32]byte{1, 2, 3}),
	}
}

func TestIssueVerify(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	key := license.Ed25519Key(pub)
	doc, err := Issue(sample(key.ID()), priv)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Verify(doc, key)
	if err != nil {
		t.Fatal(err)
	}
	if got.Attributes["maxCores"] != "64" || got.Remaining(got.IssuedAt.Time) != 5*time.Minute {
		t.Errorf("round trip: %+v", got)
	}

	otherPub, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := Verify(doc, license.Ed25519Key(otherPub)); err == nil {
		t.Error("verified with the wrong session key")
	}
	// Signed by the right key but naming another session: a confused or forged token.
	mislabeled, err := Issue(sample(key.ID()), otherPriv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(mislabeled, license.Ed25519Key(otherPub)); !errors.Is(err, ErrInvalid) {
		t.Errorf("token naming another session key: %v", err)
	}
	// The same bytes signed under another domain (a session certificate, say) must fail.
	cross, err := sigdoc.Sign(sample(key.ID()), "leasehold-session-v1", priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(cross, key); err == nil {
		t.Error("accepted a signature from another domain")
	}
}

func TestIssueRejectsInvalid(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	for name, mutate := range map[string]func(*Token){
		"zero count":     func(t *Token) { t.Count = 0 },
		"no nonce":       func(t *Token) { t.ClientNonce = "" },
		"expired window": func(t *Token) { t.ExpiresAt = t.IssuedAt },
		"no heartbeat":   func(t *Token) { t.HeartbeatInterval = 0 },
		"format":         func(t *Token) { t.FormatVersion = 2 },
		"no chain":       func(t *Token) { t.Chain = ChainPosition{} },
		"short head":     func(t *Token) { t.Chain.Head = "AAAA" },
	} {
		tok := sample("k")
		mutate(tok)
		if _, err := Issue(tok, priv); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// issueChain makes an instance key, a session certificate, and a token signed by it.
func issueChain(t *testing.T) (license.PublicKey, *sigdoc.Document, *sigdoc.Document) {
	t.Helper()
	instPub, instPriv, _ := ed25519.GenerateKey(rand.Reader)
	sessPub, sessPriv, _ := ed25519.GenerateKey(rand.Reader)
	inst := license.Ed25519Key(instPub)
	nb := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	certDoc, err := session.Issue(&session.Certificate{
		FormatVersion: session.FormatVersion, Vendor: "acme", InstanceKeyID: inst.ID(),
		SessionKey: license.Ed25519Key(sessPub), TLSSPKISHA256: EncodeNonce(make([]byte, 32)),
		NotBefore: license.NewTime(nb), NotAfter: license.NewTime(nb.Add(24 * time.Hour)),
		BootNonce: "AAAAAAAAAAAAAAAAAAAAAA", ChainSeq: 3,
	}, instPriv)
	if err != nil {
		t.Fatal(err)
	}
	tokDoc, err := Issue(sample(license.Ed25519Key(sessPub).ID()), sessPriv)
	if err != nil {
		t.Fatal(err)
	}
	return inst, certDoc, tokDoc
}

func TestVerifyEvidence(t *testing.T) {
	inst, certDoc, tokDoc := issueChain(t)
	// Long after both expired, the pair is still evidence.
	ev, err := VerifyEvidence(certDoc, tokDoc, inst)
	if err != nil {
		t.Fatal(err)
	}
	if ev.Token.Chain.Seq != 7 || ev.Certificate.BootNonce != "AAAAAAAAAAAAAAAAAAAAAA" {
		t.Errorf("evidence: %+v", ev)
	}

	otherInst, otherCert, otherTok := issueChain(t)
	cases := map[string]struct {
		cert, tok *sigdoc.Document
		key       license.PublicKey
	}{
		"another instance's pair":          {otherCert, otherTok, inst},
		"token from another session":       {certDoc, otherTok, inst},
		"certificate of another instance":  {otherCert, tokDoc, inst},
		"right pair, wrong instance key":   {certDoc, tokDoc, otherInst},
		"certificate presented as a token": {certDoc, certDoc, inst},
	}
	for name, c := range cases {
		if _, err := VerifyEvidence(c.cert, c.tok, c.key); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	tampered := *tokDoc
	tampered.Payload = append([]byte(nil), tokDoc.Payload...)
	tampered.Payload[len(tampered.Payload)-3] ^= 1
	if _, err := VerifyEvidence(certDoc, &tampered, inst); err == nil {
		t.Error("accepted a tampered token")
	}
}
