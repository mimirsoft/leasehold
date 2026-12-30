// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/mimirsoft/leasehold/internal/secmem"
	"github.com/mimirsoft/leasehold/internal/server/store"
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
// instance key. The private keys exist only in memory: the session key in a locked,
// non-dumpable secmem buffer. The TLS key is an ecdsa.PrivateKey on the Go heap, which
// can't be locked; it can't mint leases, only impersonate this server's TLS endpoint
// for at most the certificate's lifetime.
type activeSession struct {
	cert    *session.Certificate
	doc     *sigdoc.Document
	pub     ed25519.PublicKey
	tlsCert *tls.Certificate // self-signed wrapper of tlsKey, served by the client API

	mu     sync.Mutex // guards the keys: wipe unmaps keyBuf, so signing must exclude it
	keyBuf *secmem.Buffer
	tlsKey *ecdsa.PrivateKey
}

// errSessionWiped is returned when signing with a session that was rotated out.
var errSessionWiped = errors.New("session key was wiped")

// sign signs msg with the session key.
func (s *activeSession) sign(msg []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var sig []byte
	if s.keyBuf == nil || !s.keyBuf.WithCopy(func(k []byte) { sig = ed25519.Sign(k, msg) }) {
		return nil, errSessionWiped
	}
	return sig, nil
}

// keyLocked reports whether the session key is locked into RAM.
func (s *activeSession) keyLocked() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.keyBuf != nil && s.keyBuf.Locked()
}

// wipe destroys the session's private keys.
func (s *activeSession) wipe() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keyBuf.Destroy()
	s.keyBuf = nil
	s.tlsKey = nil
	s.tlsCert = nil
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

	sessPub, heapPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	keyBuf, err := secmem.Copy(heapPriv)
	clear(heapPriv)
	if err != nil {
		return err
	}
	if !keyBuf.Locked() {
		d.warnUnlockedOnce.Do(func() {
			d.log.Warn("could not lock key memory into RAM; raise the memory-lock limit (systemd LimitMEMLOCK)")
		})
	}
	tlsKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		keyBuf.Destroy()
		return err
	}
	spki, err := session.SPKIHash(&tlsKey.PublicKey)
	if err != nil {
		keyBuf.Destroy()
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
		ChainSeq:      d.store.Head().Seq,
	}
	doc, err := session.Issue(cert, signer)
	if err != nil {
		keyBuf.Destroy()
		return err
	}
	// Recorded before the session signs anything, so every token it signs sits after
	// this event in the chain.
	if _, err := d.store.Append(ctx, store.Event{Kind: "session.issue", At: now, Data: map[string]string{
		"session_key_id": cert.SessionKey.ID(), "boot_nonce": d.bootNonce,
		"not_after": cert.NotAfter.Format(time.RFC3339)}}); err != nil {
		keyBuf.Destroy()
		return fmt.Errorf("recording the session certificate: %w", err)
	}
	tlsCert, err := selfSignedCert(tlsKey, d.cfg.Vendor, cert.NotBefore.Time, cert.NotAfter.Time)
	if err != nil {
		keyBuf.Destroy()
		return err
	}

	d.sessMu.Lock()
	d.previous.wipe()
	d.previous, d.current = d.current, &activeSession{cert: cert, doc: doc, pub: sessPub,
		tlsCert: tlsCert, keyBuf: keyBuf, tlsKey: tlsKey}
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
