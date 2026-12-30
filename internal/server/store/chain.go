// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/mimirsoft/leasehold/pkg/jcs"
)

// ChainDomain separates event-chain hashes from every other Leasehold hash.
const ChainDomain = "leasehold-chain-v1"

// Position is a point in the event chain: the sequence number of the last event and
// the head hash after it. The empty chain is at seq 0 with an all-zero head.
type Position struct {
	Seq  uint64
	Head [sha256.Size]byte
}

// Event is something to record in the chain.
type Event struct {
	Kind string
	At   time.Time
	// Data is the event's detail; it must marshal to JSON with snake_case keys.
	Data any
}

// StoredEvent is an event as recorded.
type StoredEvent struct {
	Seq  uint64
	Kind string
	At   time.Time
	// Body is the canonical JSON that was hashed: {"at","data","kind","seq"}.
	Body []byte
	Head [sha256.Size]byte
}

// NextHead computes the head after appending body to a chain at prev.
func NextHead(prev [sha256.Size]byte, body []byte) [sha256.Size]byte {
	h := sha256.New()
	h.Write([]byte(ChainDomain))
	h.Write([]byte{0})
	h.Write(prev[:])
	h.Write(body)
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out
}

// eventBody is the canonical JSON of event seq.
func eventBody(seq uint64, ev *Event) ([]byte, error) {
	raw, err := json.Marshal(struct {
		Seq  uint64 `json:"seq"`
		At   string `json:"at"`
		Kind string `json:"kind"`
		Data any    `json:"data"`
	}{seq, formatTime(ev.At), ev.Kind, ev.Data})
	if err != nil {
		return nil, err
	}
	return jcs.Transform(raw)
}

func (s *Store) loadHead(ctx context.Context) error {
	var pos Position
	var head []byte
	err := s.db.QueryRowContext(ctx, "SELECT seq, head FROM events ORDER BY seq DESC LIMIT 1").Scan(&pos.Seq, &head)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return err
	default:
		copy(pos.Head[:], head)
	}
	s.head.Store(&pos)
	return nil
}

// Head returns the chain's current position. Everything up to it is committed.
func (s *Store) Head() Position { return *s.head.Load() }

// write runs fn in a transaction and, if ev isn't nil, appends ev to the chain in the
// same transaction: the change and its record commit together or not at all.
func (s *Store) write(ctx context.Context, ev *Event, fn func(*sql.Tx) error) (Position, error) {
	if ev != nil {
		s.chainMu.Lock() // appends must see the head the previous append left
		defer s.chainMu.Unlock()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Position{}, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	if fn != nil {
		if err := fn(tx); err != nil {
			return Position{}, err
		}
	}
	pos := s.Head()
	if ev != nil {
		body, err := eventBody(pos.Seq+1, ev)
		if err != nil {
			return Position{}, fmt.Errorf("store: event %s: %w", ev.Kind, err)
		}
		next := Position{Seq: pos.Seq + 1, Head: NextHead(pos.Head, body)}
		if _, err := tx.ExecContext(ctx, "INSERT INTO events (seq, kind, at, body, head) VALUES (?, ?, ?, ?, ?)",
			next.Seq, ev.Kind, formatTime(ev.At), body, next.Head[:]); err != nil {
			return Position{}, err
		}
		pos = next
	}
	if err := tx.Commit(); err != nil {
		return Position{}, err
	}
	if ev != nil {
		s.head.Store(&pos)
	}
	return pos, nil
}

// Append records an event on its own.
func (s *Store) Append(ctx context.Context, ev Event) (Position, error) {
	return s.write(ctx, &ev, nil)
}

// HeadAt returns the head after event seq, or ErrNotFound if the chain is shorter.
// seq 0 is the empty chain.
func (s *Store) HeadAt(ctx context.Context, seq uint64) ([sha256.Size]byte, error) {
	var out [sha256.Size]byte
	if seq == 0 {
		return out, nil
	}
	var head []byte
	err := s.db.QueryRowContext(ctx, "SELECT head FROM events WHERE seq = ?", seq).Scan(&head)
	if errors.Is(err, sql.ErrNoRows) {
		return out, fmt.Errorf("%w: event %d", ErrNotFound, seq)
	}
	copy(out[:], head)
	return out, err
}

// Events returns up to limit events after seq, oldest first; kindPrefix, if set,
// keeps only kinds that start with it.
func (s *Store) Events(ctx context.Context, after uint64, limit int, kindPrefix string) ([]StoredEvent, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT seq, kind, at, body, head FROM events WHERE seq > ? AND substr(kind, 1, ?) = ? ORDER BY seq LIMIT ?",
		after, len(kindPrefix), kindPrefix, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []StoredEvent
	for rows.Next() {
		var e StoredEvent
		var at string
		var head []byte
		if err := rows.Scan(&e.Seq, &e.Kind, &at, &e.Body, &head); err != nil {
			return nil, err
		}
		if e.At, err = parseTime(at); err != nil {
			return nil, err
		}
		copy(e.Head[:], head)
		out = append(out, e)
	}
	return out, rows.Err()
}

// ErrChainBroken is returned by VerifyChain when a stored head doesn't follow from
// the events before it.
var ErrChainBroken = errors.New("store: event chain does not verify")

// VerifyChain recomputes every head from the stored bodies and returns the position
// reached. It detects corruption and naive edits, not a rewrite that recomputes the
// hashes: the evidence against that is held by clients (design §8.2).
func (s *Store) VerifyChain(ctx context.Context) (Position, error) {
	var pos Position
	for {
		evs, err := s.Events(ctx, pos.Seq, 1000, "")
		if err != nil {
			return pos, err
		}
		if len(evs) == 0 {
			return pos, nil
		}
		for _, e := range evs {
			if e.Seq != pos.Seq+1 {
				return pos, fmt.Errorf("%w: event %d follows %d", ErrChainBroken, e.Seq, pos.Seq)
			}
			want := NextHead(pos.Head, e.Body)
			if !bytes.Equal(want[:], e.Head[:]) {
				return pos, fmt.Errorf("%w at event %d", ErrChainBroken, e.Seq)
			}
			pos = Position{Seq: e.Seq, Head: e.Head}
		}
	}
}

// Violation is a recorded fork, rollback or clone finding.
type Violation struct {
	ID         int64
	Kind       string
	Evidence   string
	Detail     string
	DetectedAt time.Time
	ChainSeq   uint64
	AckedAt    *time.Time
	AckReason  string
}

// RecordViolation stores a finding and its chain event together. Evidence already
// recorded is ErrExists, and nothing is written.
func (s *Store) RecordViolation(ctx context.Context, v *Violation) error {
	pos, err := s.write(ctx, &Event{Kind: "integrity." + v.Kind, At: v.DetectedAt, Data: map[string]string{
		"evidence": v.Evidence, "detail": v.Detail}}, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM integrity WHERE evidence = ?", v.Evidence).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return fmt.Errorf("%w: evidence %s", ErrExists, v.Evidence)
		}
		// write holds chainMu while fn runs, so the event lands at the next seq.
		res, err := tx.ExecContext(ctx,
			"INSERT INTO integrity (kind, evidence, detail, detected_at, chain_seq) VALUES (?, ?, ?, ?, ?)",
			v.Kind, v.Evidence, v.Detail, formatTime(v.DetectedAt), s.Head().Seq+1)
		if err != nil {
			return err
		}
		v.ID, err = res.LastInsertId()
		return err
	})
	if err != nil {
		return err
	}
	v.ChainSeq = pos.Seq
	return nil
}

// Violations returns every recorded finding, oldest first.
func (s *Store) Violations(ctx context.Context) ([]Violation, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT id, kind, evidence, detail, detected_at, chain_seq, acked_at, ack_reason FROM integrity ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []Violation
	for rows.Next() {
		var v Violation
		var at string
		var acked, reason sql.NullString
		if err := rows.Scan(&v.ID, &v.Kind, &v.Evidence, &v.Detail, &at, &v.ChainSeq, &acked, &reason); err != nil {
			return nil, err
		}
		if v.DetectedAt, err = parseTime(at); err != nil {
			return nil, err
		}
		if acked.Valid {
			t, err := parseTime(acked.String)
			if err != nil {
				return nil, err
			}
			v.AckedAt = &t
		}
		v.AckReason = reason.String
		out = append(out, v)
	}
	return out, rows.Err()
}

// AckViolations records an administrator's acknowledgment of every unacknowledged
// finding, in the table and in the chain, and returns the ids acknowledged.
func (s *Store) AckViolations(ctx context.Context, reason string, at time.Time) ([]int64, error) {
	var ids []int64
	ev := &Event{Kind: "integrity.ack", At: at}
	_, err := s.write(ctx, ev, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, "SELECT id FROM integrity WHERE acked_at IS NULL ORDER BY id")
		if err != nil {
			return err
		}
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return err
		}
		if len(ids) == 0 {
			return fmt.Errorf("%w: no unacknowledged integrity events", ErrNotFound)
		}
		if _, err := tx.ExecContext(ctx, "UPDATE integrity SET acked_at = ?, ack_reason = ? WHERE acked_at IS NULL",
			formatTime(at), reason); err != nil {
			return err
		}
		ev.Data = map[string]any{"ids": ids, "reason": reason}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return ids, nil
}
