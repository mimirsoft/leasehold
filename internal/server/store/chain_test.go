// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

// TestNextHeadVector pins the chain hash, so SDKs and report verifiers in other
// languages can check theirs against it.
func TestNextHeadVector(t *testing.T) {
	body := []byte(`{"at":"2027-03-01T12:00:00Z","data":{"instance_key_id":"0123456789abcdef"},"kind":"chain.start","seq":1}`)
	h := NextHead([32]byte{}, body)
	want := sha256.Sum256(append(append([]byte("leasehold-chain-v1\x00"), make([]byte, 32)...), body...))
	if h != want {
		t.Fatalf("NextHead = %x, want %x", h, want)
	}
	ev := &Event{Kind: "chain.start", At: time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC),
		Data: map[string]string{"instance_key_id": "0123456789abcdef"}}
	got, err := eventBody(1, ev)
	if err != nil || string(got) != string(body) {
		t.Fatalf("eventBody = %s, %v; want %s", got, err, body)
	}
}

func TestChainAppendAndReopen(t *testing.T) {
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "leasehold.db")
	s := open(t, file)
	at := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	if s.Head() != (Position{}) {
		t.Fatalf("new chain at %+v", s.Head())
	}

	p1, err := s.Append(ctx, Event{Kind: "chain.start", At: at, Data: map[string]string{"instance_key_id": "k"}})
	if err != nil || p1.Seq != 1 {
		t.Fatalf("Append = %+v, %v", p1, err)
	}
	l := &Lease{LeaseID: "A", LicenseID: "L1", Product: "p", Feature: "f", Count: 1, SeatKey: "lease:A",
		ClientNonce: []byte("n"), CreatedAt: at, ExpiresAt: at.Add(time.Minute)}
	p2, err := s.InsertLease(ctx, l, Event{Kind: "lease.grant", At: at, Data: map[string]string{"lease_id": "A"}})
	if err != nil || p2.Seq != 2 || p2 != s.Head() {
		t.Fatalf("InsertLease = %+v, %v; head %+v", p2, err, s.Head())
	}
	// A failed change records nothing and leaves the head alone.
	if _, err := s.InsertLease(ctx, l, Event{Kind: "lease.grant", At: at}); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate lease: %v", err)
	}
	if err := s.RevokeLease(ctx, "missing", at, Event{Kind: "lease.revoke", At: at}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoke missing: %v", err)
	}
	if s.Head() != p2 {
		t.Fatalf("head moved to %+v after failed writes", s.Head())
	}
	// Renewals aren't recorded.
	if err := s.RenewLease(ctx, "A", "L1", at.Add(2*time.Minute)); err != nil || s.Head() != p2 {
		t.Fatalf("renew: %v, head %+v", err, s.Head())
	}
	if err := s.Install(ctx, nil, []LicenseBlock{{LicenseID: "L1", Block: []byte("b")}}, at); err != nil {
		t.Fatal(err)
	}

	_ = s.Close()
	s = open(t, file)
	if s.Head().Seq != 3 {
		t.Fatalf("head after reopen %+v", s.Head())
	}
	h2, err := s.HeadAt(ctx, 2)
	if err != nil || h2 != p2.Head {
		t.Errorf("HeadAt(2) = %x, %v", h2, err)
	}
	if _, err := s.HeadAt(ctx, 4); !errors.Is(err, ErrNotFound) {
		t.Errorf("HeadAt beyond the chain: %v", err)
	}
	if h0, err := s.HeadAt(ctx, 0); err != nil || h0 != ([32]byte{}) {
		t.Errorf("HeadAt(0) = %x, %v", h0, err)
	}
	evs, err := s.Events(ctx, 0, 10, "lease.")
	if err != nil || len(evs) != 1 || evs[0].Seq != 2 {
		t.Errorf("Events(lease.) = %+v, %v", evs, err)
	}
	if pos, err := s.VerifyChain(ctx); err != nil || pos != s.Head() {
		t.Errorf("VerifyChain = %+v, %v", pos, err)
	}

	// A stored head that doesn't follow from its body is caught.
	if _, err := s.db.ExecContext(ctx, "UPDATE events SET body = ? WHERE seq = 2", []byte(`{"kind":"edited"}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.VerifyChain(ctx); !errors.Is(err, ErrChainBroken) {
		t.Errorf("VerifyChain after an edit: %v", err)
	}
}

func TestViolations(t *testing.T) {
	ctx := context.Background()
	s := open(t, filepath.Join(t.TempDir(), "leasehold.db"))
	at := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	if _, err := s.AckViolations(ctx, "nothing to ack", at); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ack with nothing recorded: %v", err)
	}
	v := &Violation{Kind: "fork", Evidence: "fork:5:" + hex.EncodeToString([]byte("x")), Detail: "d", DetectedAt: at}
	if err := s.RecordViolation(ctx, v); err != nil {
		t.Fatal(err)
	}
	if v.ID == 0 || v.ChainSeq != 1 || s.Head().Seq != 1 {
		t.Fatalf("recorded %+v, head %+v", v, s.Head())
	}
	dup := *v
	if err := s.RecordViolation(ctx, &dup); !errors.Is(err, ErrExists) || s.Head().Seq != 1 {
		t.Fatalf("same evidence again: %v, head %d", err, s.Head().Seq)
	}
	if err := s.RecordViolation(ctx, &Violation{Kind: "rollback", Evidence: "rollback:9", Detail: "d", DetectedAt: at}); err != nil {
		t.Fatal(err)
	}
	ids, err := s.AckViolations(ctx, "restored from backup", at.Add(time.Hour))
	if err != nil || len(ids) != 2 {
		t.Fatalf("ack = %v, %v", ids, err)
	}
	vs, err := s.Violations(ctx)
	if err != nil || len(vs) != 2 || vs[0].AckedAt == nil || vs[1].AckReason != "restored from backup" || vs[1].ChainSeq != 2 {
		t.Fatalf("violations = %+v, %v", vs, err)
	}
	evs, err := s.Events(ctx, 0, 10, "integrity.")
	if err != nil || len(evs) != 3 || evs[2].Kind != "integrity.ack" {
		t.Fatalf("integrity events = %+v, %v", evs, err)
	}
}
