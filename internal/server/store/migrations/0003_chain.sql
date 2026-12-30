-- SPDX-License-Identifier: Apache-2.0
-- Event chain and integrity findings (Phase 1 task 9, design §8.2).

-- The hash-chained event log: head_n = SHA-256("leasehold-chain-v1" 0x00 ‖ head_{n-1} ‖
-- body_n), with head_0 all zeros. body is the event's canonical JSON exactly as hashed.
-- Lease tokens carry (seq, head), so clients can later prove what this server said.
CREATE TABLE events (
    seq  INTEGER PRIMARY KEY CHECK (seq > 0),
    kind TEXT NOT NULL,
    at   TEXT NOT NULL,
    body BLOB NOT NULL,
    head BLOB NOT NULL CHECK (length(head) = 32)
) STRICT;

-- Fork, rollback and clone findings. evidence identifies what was seen (for example
-- the presented chain position), so the same evidence is recorded once.
CREATE TABLE integrity (
    id          INTEGER PRIMARY KEY,
    kind        TEXT NOT NULL,
    evidence    TEXT NOT NULL UNIQUE,
    detail      TEXT NOT NULL,
    detected_at TEXT NOT NULL,
    chain_seq   INTEGER NOT NULL,
    acked_at    TEXT,
    ack_reason  TEXT
) STRICT;
