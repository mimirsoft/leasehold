// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/mimirsoft/leasehold/pkg/license"
	"github.com/mimirsoft/leasehold/pkg/session"
	"github.com/mimirsoft/leasehold/pkg/sigdoc"
)

// Session timing (decision K2): certificates are valid for 24 h and rotated after 20 h,
// so a certificate's successor is always in place well before it expires.
const (
	DefaultSessionLifetime    = 24 * time.Hour
	DefaultSessionRotateAfter = 20 * time.Hour
	sessionRetry              = time.Minute
)

// activeSession is a session key, its TLS key, and the certificate binding them to the
// instance key. The private keys exist only in memory.
type activeSession struct {
	cert   *session.Certificate
	doc    *sigdoc.Document
	key    ed25519.PrivateKey
	tlsKey *ecdsa.PrivateKey
}

// wipe clears the session's private keys (best effort; task 7c adds mlock).
func (s *activeSession) wipe() {
	if s == nil {
		return
	}
	clear(s.key)
	s.key = nil
	s.tlsKey = nil
}

func newBootNonce() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// rotateSession unseals the instance key just long enough to certify a fresh session
// key and TLS key, then wipes it. The previous session stays usable until its
// certificate expires; the one before it is wiped.
func (d *Daemon) rotateSession(ctx context.Context) error {
	if !d.haveInstanceKey() {
		return errNoInstanceKey
	}
	fp, err := d.fingerprint()
	if err != nil {
		return err
	}
	signer, err := d.keys.Open(ctx, fp)
	if err != nil {
		return fmt.Errorf("unlocking instance key: %w", err)
	}
	defer signer.Close() //nolint:errcheck // wipe

	sessPub, sessPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	tlsKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		clear(sessPriv)
		return err
	}
	spki, err := session.SPKIHash(&tlsKey.PublicKey)
	if err != nil {
		clear(sessPriv)
		return err
	}
	now := d.now()
	cert := &session.Certificate{
		FormatVersion: session.FormatVersion,
		Vendor:        d.cfg.Vendor,
		InstanceKeyID: d.instKey().ID(),
		SessionKey:    license.Ed25519Key(sessPub),
		TLSSPKISHA256: spki,
		NotBefore:     license.NewTime(now),
		NotAfter:      license.NewTime(now.Add(d.sessionLifetime)),
		BootNonce:     d.bootNonce,
	}
	doc, err := session.Issue(cert, signer)
	if err != nil {
		clear(sessPriv)
		return err
	}

	d.sessMu.Lock()
	d.previous.wipe()
	d.previous, d.current = d.current, &activeSession{cert: cert, doc: doc, key: sessPriv, tlsKey: tlsKey}
	d.sessionProblem = ""
	d.sessMu.Unlock()
	d.log.Info("session certificate issued", "session_key_id", cert.SessionKey.ID(),
		"not_after", cert.NotAfter.Format(time.RFC3339))
	return nil
}

// sessions returns the current and previous sessions (either may be nil).
func (d *Daemon) sessions() (current, previous *activeSession, problem string) {
	d.sessMu.RLock()
	defer d.sessMu.RUnlock()
	return d.current, d.previous, d.sessionProblem
}

// sessionLoop keeps a valid session: it rotates now, then after SessionRotateAfter, and
// retries every minute while the instance key can't be used (for example after a
// hardware change, until the customer reactivates).
func (d *Daemon) sessionLoop(ctx context.Context) {
	// A request queued before the loop started is covered by the first rotation.
	select {
	case <-d.rotateNow:
	default:
	}
	for {
		next := d.sessionRotateAfter
		if err := d.rotateSession(ctx); err != nil {
			next = sessionRetry
			d.sessMu.Lock()
			changed := d.sessionProblem != err.Error()
			d.sessionProblem = err.Error()
			d.sessMu.Unlock()
			if changed { // log once per distinct problem, not every retry
				d.log.Error("cannot issue a session certificate; clients will not accept this server until it can", "err", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-d.rotateNow:
		case <-time.After(next):
		}
	}
}

// requestRotation asks the session loop to rotate immediately (for example when the
// instance key was just created).
func (d *Daemon) requestRotation() {
	select {
	case d.rotateNow <- struct{}{}:
	default:
	}
}

func (d *Daemon) wipeSessions() {
	d.sessMu.Lock()
	defer d.sessMu.Unlock()
	d.current.wipe()
	d.previous.wipe()
	d.current, d.previous = nil, nil
}
