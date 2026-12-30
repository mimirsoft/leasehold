// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/mimirsoft/leasehold/internal/server/adminclient"
	"github.com/mimirsoft/leasehold/pkg/license"
	"github.com/mimirsoft/leasehold/pkg/session"
)

func newDaemon(t *testing.T, opts Options) *Daemon {
	t.Helper()
	d, err := New(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func TestSessionCertificateVerifies(t *testing.T) {
	d := newDaemon(t, Options{Config: testConfig(t), Host: fixtureHost(t, "x86-baremetal-nvme"), Now: clock(issueTime)})
	if err := d.rotateSession(context.Background()); err != nil {
		t.Fatal(err)
	}
	cur, prev, _ := d.sessions()
	if cur == nil || prev != nil {
		t.Fatalf("after first rotation: current %v, previous %v", cur, prev)
	}
	// What a client does: verify against the instance key from the license.
	c, err := session.Verify(cur.doc, d.instKey(), issueTime.Add(time.Hour), 0)
	if err != nil {
		t.Fatal(err)
	}
	if !c.SessionKey.Equal(license.Ed25519Key(cur.key.Public().(ed25519.PublicKey))) {
		t.Error("certificate doesn't name the in-memory session key")
	}
	if err := c.CheckTLS(&cur.tlsKey.PublicKey); err != nil {
		t.Errorf("certificate doesn't name the TLS key: %v", err)
	}
	if got := c.NotAfter.Sub(c.NotBefore.Time); got != DefaultSessionLifetime {
		t.Errorf("lifetime = %v", got)
	}
	if c.BootNonce != d.bootNonce || c.Vendor != "acme" {
		t.Errorf("certificate fields: %+v", c)
	}
}

func TestSessionRotationKeepsPreviousAndWipesOlder(t *testing.T) {
	d := newDaemon(t, Options{Config: testConfig(t), Host: fixtureHost(t, "x86-baremetal-nvme"), Now: clock(issueTime)})
	ctx := context.Background()
	if err := d.rotateSession(ctx); err != nil {
		t.Fatal(err)
	}
	first, _, _ := d.sessions()
	firstKey := first.key // same backing array; wipe clears it in place
	if err := d.rotateSession(ctx); err != nil {
		t.Fatal(err)
	}
	cur, prev, _ := d.sessions()
	if prev != first || cur == first {
		t.Fatal("second rotation must move the first session to previous")
	}
	if allZero(firstKey) {
		t.Fatal("previous session's key was wiped while it may still be in use")
	}
	if err := d.rotateSession(ctx); err != nil {
		t.Fatal(err)
	}
	if !allZero(firstKey) {
		t.Error("a session two rotations old must be wiped")
	}
	_ = d.Close()
	if cur, prev, _ := d.sessions(); cur != nil || prev != nil {
		t.Error("sessions survive Close")
	}
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return len(b) > 0
}

func TestSessionLoopRotates(t *testing.T) {
	cfg := testConfig(t)
	startWith(t, Options{Config: cfg, Host: fixtureHost(t, "x86-baremetal-nvme"),
		SessionLifetime: time.Hour, SessionRotateAfter: 30 * time.Millisecond})
	c := adminclient.New(cfg.AdminSocket)
	first := status(t, c).GetSessionKeyId()
	deadline := time.Now().Add(5 * time.Second)
	for first == "" || status(t, c).GetSessionKeyId() == first {
		if time.Now().After(deadline) {
			t.Fatal("session never rotated")
		}
		if first == "" {
			first = status(t, c).GetSessionKeyId()
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestNoSessionOnOtherHardware(t *testing.T) {
	cfg := testConfig(t)
	stop := startWith(t, Options{Config: cfg, Host: fixtureHost(t, "x86-baremetal-nvme")})
	stop()
	startWith(t, Options{Config: cfg, Host: fixtureHost(t, "x86-sata-lvm-luks")})
	c := adminclient.New(cfg.AdminSocket)
	var st = status(t, c)
	deadline := time.Now().Add(5 * time.Second)
	for st.GetSessionProblem() == "" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
		st = status(t, c)
	}
	if st.GetSessionKeyId() != "" || !strings.Contains(st.GetSessionProblem(), "cannot unseal") {
		t.Errorf("status on other hardware = %v", st)
	}
}

func TestSessionAtStartup(t *testing.T) {
	cfg := testConfig(t)
	startWith(t, Options{Config: cfg, Host: fixtureHost(t, "x86-baremetal-nvme"), Now: clock(issueTime)})
	c := adminclient.New(cfg.AdminSocket)
	var st = status(t, c)
	deadline := time.Now().Add(5 * time.Second)
	for st.GetSessionKeyId() == "" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
		st = status(t, c)
	}
	if len(st.GetSessionKeyId()) != 16 || !st.GetSessionNotAfter().AsTime().Equal(issueTime.Add(DefaultSessionLifetime)) {
		t.Errorf("status = %v", st)
	}
}
