// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"fmt"
	"time"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/types/known/timestamppb"

	adminv1 "github.com/mimirsoft/leasehold/gen/leasehold/admin/v1alpha"
	leasev1 "github.com/mimirsoft/leasehold/gen/leasehold/v1alpha"
	"github.com/mimirsoft/leasehold/internal/server/store"
	"github.com/mimirsoft/leasehold/pkg/lease"
	"github.com/mimirsoft/leasehold/pkg/license"
	"github.com/mimirsoft/leasehold/pkg/sigdoc"
)

// Kinds of integrity finding (design §8.2).
const (
	// violationFork: a client holds a genuine token whose chain head differs from ours
	// at the same position. Two copies of this server diverged.
	violationFork = "fork"
	// violationRollback: a client holds a genuine token from beyond our chain's end. The
	// database was restored from an older copy, or a clone has moved ahead.
	violationRollback = "rollback"
	// violationClone: another daemon with our instance key beacons on the LAN.
	violationClone = "clone"
)

// maxAckReason bounds an acknowledgment's text.
const maxAckReason = 1000

func fromProto(d *leasev1.SignedDocument) *sigdoc.Document {
	return &sigdoc.Document{Payload: d.GetPayload(), Alg: d.GetAlg(), KeyID: d.GetKeyId(), Signature: d.GetSignature()}
}

// startChain records the first event, binding the chain to the instance key.
func (d *Daemon) startChain(ctx context.Context) error {
	if !d.haveInstanceKey() || d.store.Head().Seq != 0 {
		return nil
	}
	_, err := d.store.Append(ctx, store.Event{Kind: "chain.start", At: d.now(),
		Data: map[string]string{"instance_key_id": d.instKey().ID(), "version": d.version}})
	return err
}

func (d *Daemon) loadViolations(ctx context.Context) error {
	vs, err := d.store.Violations(ctx)
	if err != nil {
		return err
	}
	d.violMu.Lock()
	d.violations = vs
	d.violMu.Unlock()
	return nil
}

// checkEvidence compares the token a client presents with Checkout against our own
// chain. Only a token signed by a session certificate of our instance key counts, so
// nobody can raise a finding with made-up numbers. Anything else is ignored: the
// client may hold a token from another server, and that's no reason to refuse it.
func (d *Daemon) checkEvidence(ctx context.Context, certPB, tokPB *leasev1.SignedDocument, peer string) {
	if tokPB == nil && certPB == nil {
		return
	}
	if tokPB == nil || certPB == nil {
		d.log.Debug("ignoring incomplete fork evidence: last_token needs last_session_certificate", "peer", peer)
		return
	}
	if !d.haveInstanceKey() {
		return
	}
	ev, err := lease.VerifyEvidence(fromProto(certPB), fromProto(tokPB), d.instKey())
	if err != nil {
		d.log.Debug("ignoring fork evidence that doesn't verify against this instance key", "peer", peer, "err", err)
		return
	}
	pos := ev.Token.Chain
	presented, _ := pos.HeadBytes() // validated by VerifyEvidence
	own := d.store.Head()
	issuedBy := fmt.Sprintf("token %s issued %s by session key %s (boot %s)", ev.Token.LeaseID,
		ev.Token.IssuedAt.Format(time.RFC3339), ev.Certificate.SessionKey.ID(), ev.Certificate.BootNonce)
	var kind, detail string
	if pos.Seq > own.Seq {
		kind = violationRollback
		detail = fmt.Sprintf("client %s holds a %s at event %d, but this server's chain ends at event %d: "+
			"its database was restored from an older copy, or a copy of this server has moved ahead", peer, issuedBy, pos.Seq, own.Seq)
	} else {
		h, err := d.store.HeadAt(ctx, pos.Seq)
		if err != nil {
			d.log.Error("checking fork evidence", "err", err)
			return
		}
		if h == presented {
			return // consistent with our history
		}
		kind = violationFork
		detail = fmt.Sprintf("client %s holds a %s at event %d with a different chain head than this server's: "+
			"another copy of this server (same instance key) granted seats after the two diverged", peer, issuedBy, pos.Seq)
	}
	// One finding per token position, whichever way it's first classified: a restored
	// server's chain later grows past the token, and the rollback then looks like a fork.
	d.recordViolation(ctx, kind, fmt.Sprintf("token:%d:%s", pos.Seq, pos.Head), detail)
}

// recordViolation stores a finding once and applies on_fork: deny.
func (d *Daemon) recordViolation(ctx context.Context, kind, evidence, detail string) {
	v := &store.Violation{Kind: kind, Evidence: evidence, Detail: detail, DetectedAt: d.now()}
	err := d.store.RecordViolation(ctx, v)
	switch {
	case errors.Is(err, store.ErrExists):
		return
	case err != nil:
		d.log.Error("recording integrity violation", "kind", kind, "detail", detail, "err", err)
		return
	}
	d.violMu.Lock()
	d.violations = append(d.violations, *v)
	d.violMu.Unlock()
	d.log.Error("INTEGRITY VIOLATION: this server's license may be in use on more than one server",
		"kind", kind, "detail", detail, "integrity_event", v.ID, "chain_seq", v.ChainSeq)
	if _, _, err := d.evaluateLicenses(ctx); err != nil { // on_fork: deny takes effect now
		d.log.Error("evaluating licenses", "err", err)
	}
}

// denyingViolation returns the finding that makes l inactive under on_fork: deny, or
// nil. A finding affects the licenses issued before it was detected; the vendor lifts
// it by issuing a new license (D5 option B for the licenses that ask for it).
// Acknowledging a finding doesn't lift it, or deny would be no stronger than warn.
func (d *Daemon) denyingViolation(l *license.License) *store.Violation {
	if l.Binding.OnFork != license.OnForkDeny {
		return nil
	}
	d.violMu.RLock()
	defer d.violMu.RUnlock()
	for i := range d.violations {
		if v := &d.violations[i]; !v.DetectedAt.Before(l.IssuedAt.Time) {
			return v
		}
	}
	return nil
}

func (d *Daemon) violationCounts() (all, unacked int) {
	d.violMu.RLock()
	defer d.violMu.RUnlock()
	for _, v := range d.violations {
		if v.AckedAt == nil {
			unacked++
		}
	}
	return len(d.violations), unacked
}

func (a *adminService) ListIntegrity(ctx context.Context, _ *adminv1.ListIntegrityRequest) (*adminv1.ListIntegrityResponse, error) {
	vs, err := a.d.store.Violations(ctx)
	if err != nil {
		return nil, err
	}
	head := a.d.store.Head()
	resp := &adminv1.ListIntegrityResponse{ChainSeq: head.Seq, ChainHead: head.Head[:]}
	if _, err := a.d.store.VerifyChain(ctx); err != nil {
		resp.ChainProblem = err.Error()
	}
	for _, v := range vs {
		e := &adminv1.IntegrityEvent{Id: v.ID, Kind: v.Kind, Detail: v.Detail,
			DetectedAt: timestamppb.New(v.DetectedAt), ChainSeq: v.ChainSeq, AckReason: v.AckReason}
		if v.AckedAt != nil {
			e.AckedAt = timestamppb.New(*v.AckedAt)
		}
		resp.Events = append(resp.Events, e)
	}
	return resp, nil
}

func (a *adminService) AckIntegrity(ctx context.Context, req *adminv1.AckIntegrityRequest) (*adminv1.AckIntegrityResponse, error) {
	reason := req.GetReason()
	if reason == "" || len(reason) > maxAckReason {
		return nil, invalid("a reason of 1-%d bytes is required; it's recorded for the vendor", maxAckReason)
	}
	ids, err := a.d.store.AckViolations(ctx, reason, a.d.now())
	if errors.Is(err, store.ErrNotFound) {
		return nil, connect.NewError(connect.CodeFailedPrecondition, "there are no unacknowledged integrity events")
	}
	if err != nil {
		return nil, err
	}
	if err := a.d.loadViolations(ctx); err != nil {
		return nil, err
	}
	a.d.log.Warn("integrity events acknowledged by an administrator", "ids", ids, "reason", reason)
	return &adminv1.AckIntegrityResponse{Acknowledged: ids}, nil
}
