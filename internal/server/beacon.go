// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/mimirsoft/leasehold/internal/server/config"
	"github.com/mimirsoft/leasehold/pkg/license"
	"github.com/mimirsoft/leasehold/pkg/session"
	"github.com/mimirsoft/leasehold/pkg/sigdoc"
)

// The LAN beacon (design §8.2): every daemon multicasts its instance key id and boot
// nonce. A daemon that hears its own instance key with another boot nonce has a clone
// on the network.
//
// Beacons are signed by the session key and carry the session certificate, so only a
// genuine copy of this server can produce one: a forged beacon would otherwise let
// anyone on the LAN raise a clone finding, which under on_fork: deny is a denial of
// service. A recorded beacon can't be replayed against a later boot either, because it
// must have been sent after this daemon started.
const (
	beaconDomain        = "leasehold-beacon-v1"
	beaconFormatVersion = 1
	// DefaultBeaconInterval is how often a beacon is sent.
	DefaultBeaconInterval = 30 * time.Second
	beaconMaxSize         = 4096
	// beaconSkew is how far a beacon's sent_at may be from our clock.
	beaconSkew = 2 * time.Minute
)

// beaconPayload is the signed part of a beacon.
type beaconPayload struct {
	FormatVersion int          `json:"format_version"`
	Vendor        string       `json:"vendor"`
	InstanceKeyID string       `json:"instance_key_id"`
	BootNonce     string       `json:"boot_nonce"`
	SessionKeyID  string       `json:"session_key_id"`
	SentAt        license.Time `json:"sent_at"`
	// ChainSeq is the sender's chain length, for the operator's diagnosis.
	ChainSeq uint64 `json:"chain_seq"`
}

// wireDoc is a sigdoc.Document as JSON ([]byte fields are base64).
type wireDoc struct {
	Payload   []byte `json:"payload"`
	Alg       string `json:"alg"`
	KeyID     string `json:"key_id"`
	Signature []byte `json:"signature"`
}

func toWire(d *sigdoc.Document) wireDoc {
	return wireDoc{Payload: d.Payload, Alg: d.Alg, KeyID: d.KeyID, Signature: d.Signature}
}

func (w wireDoc) doc() *sigdoc.Document {
	return &sigdoc.Document{Payload: w.Payload, Alg: w.Alg, KeyID: w.KeyID, Signature: w.Signature}
}

// beaconMessage is one datagram.
type beaconMessage struct {
	Certificate wireDoc `json:"certificate"`
	Beacon      wireDoc `json:"beacon"`
}

// makeBeacon returns the datagram to send now, or nil without a session.
func (d *Daemon) makeBeacon() ([]byte, error) {
	sess, err := d.signingSession()
	if err != nil {
		return nil, nil //nolint:nilerr // nothing to send until there's a session
	}
	doc, err := sigdoc.Sign(&beaconPayload{
		FormatVersion: beaconFormatVersion, Vendor: d.cfg.Vendor, InstanceKeyID: sess.cert.InstanceKeyID,
		BootNonce: d.bootNonce, SessionKeyID: sess.cert.SessionKey.ID(),
		SentAt: license.NewTime(d.now()), ChainSeq: d.store.Head().Seq,
	}, beaconDomain, sess)
	if errors.Is(err, errSessionWiped) {
		return nil, nil // rotated meanwhile; the next tick uses the new session
	}
	if err != nil {
		return nil, err
	}
	return json.Marshal(beaconMessage{Certificate: toWire(sess.doc), Beacon: toWire(doc)})
}

// errNotClone means a beacon is not evidence of a clone (ours, another server's, stale,
// or not genuine).
var errNotClone = errors.New("not a clone beacon")

// parseBeacon verifies a datagram and returns the sender's payload if it's a genuine
// beacon of another running copy of this server.
func (d *Daemon) parseBeacon(msg []byte) (*beaconPayload, error) {
	if len(msg) > beaconMaxSize || !d.haveInstanceKey() {
		return nil, errNotClone
	}
	var m beaconMessage
	if err := json.Unmarshal(msg, &m); err != nil {
		return nil, fmt.Errorf("%w: %w", errNotClone, err)
	}
	// Cheap filter before any signature check: most beacons on a LAN are other servers'.
	inst := d.instKey()
	if m.Certificate.KeyID != inst.ID() {
		return nil, errNotClone
	}
	cert, err := session.VerifySignature(m.Certificate.doc(), inst)
	if err != nil {
		return nil, fmt.Errorf("%w: certificate: %w", errNotClone, err)
	}
	var p beaconPayload
	if err := m.Beacon.doc().Verify(beaconDomain, cert.SessionKey, &p); err != nil {
		return nil, fmt.Errorf("%w: beacon: %w", errNotClone, err)
	}
	switch {
	case p.FormatVersion != beaconFormatVersion, p.Vendor != d.cfg.Vendor, p.InstanceKeyID != cert.InstanceKeyID,
		p.BootNonce != cert.BootNonce, p.SessionKeyID != cert.SessionKey.ID():
		return nil, fmt.Errorf("%w: beacon doesn't match its certificate", errNotClone)
	case p.BootNonce == d.bootNonce:
		return nil, errNotClone // our own, looped back
	}
	now := d.now()
	if p.SentAt.Before(d.started) || p.SentAt.Before(now.Add(-beaconSkew)) || p.SentAt.After(now.Add(beaconSkew)) {
		return nil, fmt.Errorf("%w: sent at %s, outside this boot", errNotClone, p.SentAt.Format(time.RFC3339))
	}
	return &p, nil
}

// handleBeacon records a clone finding for a genuine beacon from another copy.
func (d *Daemon) handleBeacon(ctx context.Context, msg []byte, from string) {
	p, err := d.parseBeacon(msg)
	if err != nil {
		return
	}
	d.recordViolation(ctx, violationClone, "beacon:"+p.BootNonce, fmt.Sprintf(
		"another leaseholdd with this server's instance key %s is running at %s (boot %s, session key %s, chain at event %d); "+
			"this server's chain is at event %d", p.InstanceKeyID, from, p.BootNonce, p.SessionKeyID, p.ChainSeq, d.store.Head().Seq))
}

func (d *Daemon) setBeaconState(s string) { d.beaconState.Store(&s) }

// startBeacon joins the multicast group and runs the sender and receiver until ctx
// ends. Failing to join isn't fatal: the beacon is a second signal (§8.2) and some
// networks have no multicast.
func (d *Daemon) startBeacon(ctx context.Context, wg *sync.WaitGroup) {
	if d.cfg.Beacon == config.BeaconOff {
		d.setBeaconState("disabled")
		return
	}
	group, err := net.ResolveUDPAddr("udp4", d.cfg.Beacon)
	if err == nil {
		var rx, tx *net.UDPConn
		if rx, err = net.ListenMulticastUDP("udp4", nil, group); err == nil {
			if tx, err = net.DialUDP("udp4", nil, group); err != nil {
				_ = rx.Close()
			} else {
				d.setBeaconState("multicast " + d.cfg.Beacon)
				wg.Go(func() { d.beaconReceiver(ctx, rx) })
				wg.Go(func() { d.beaconSender(ctx, tx) })
				return
			}
		}
	}
	d.setBeaconState("unavailable: " + err.Error())
	d.log.Warn("LAN beacon unavailable; clone detection relies on clients only", "beacon", d.cfg.Beacon, "err", err)
}

func (d *Daemon) beaconSender(ctx context.Context, tx *net.UDPConn) {
	defer tx.Close() //nolint:errcheck // UDP
	t := time.NewTicker(d.beaconInterval)
	defer t.Stop()
	warned := false
	for {
		msg, err := d.makeBeacon()
		if err == nil && msg != nil {
			_, err = tx.Write(msg)
		}
		if err != nil && !warned {
			d.log.Warn("sending LAN beacon", "err", err)
			warned = true // a network without multicast fails every time
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (d *Daemon) beaconReceiver(ctx context.Context, rx *net.UDPConn) {
	go func() { <-ctx.Done(); _ = rx.Close() }()
	buf := make([]byte, beaconMaxSize+1)
	for {
		n, from, err := rx.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() == nil {
				d.log.Warn("LAN beacon receiver stopped", "err", err)
				d.setBeaconState("stopped: " + err.Error())
			}
			return
		}
		d.handleBeacon(ctx, buf[:n], from.IP.String())
	}
}
