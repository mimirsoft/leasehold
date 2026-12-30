-- SPDX-License-Identifier: Apache-2.0
-- Leases (Phase 1 task 8, design §5.4). Every grant and renewal is written here before
-- the client hears about it, so a restart neither loses seats nor grants them twice.

CREATE TABLE leases (
    lease_id        TEXT PRIMARY KEY,
    -- License the current token names (the one granting the seat right now; it can
    -- change on renewal when counts are pooled across licenses).
    license_id      TEXT NOT NULL,
    product         TEXT NOT NULL,
    feature         TEXT NOT NULL,
    count           INTEGER NOT NULL CHECK (count > 0),
    -- Leases with the same seat_key share seats (dup_group); for dup_group "none" it's
    -- the lease id.
    seat_key        TEXT NOT NULL,
    client_nonce    BLOB NOT NULL,
    -- Reported by the client, for administrators; not trusted.
    client_user     TEXT NOT NULL,
    client_host     TEXT NOT NULL,
    client_pid      INTEGER NOT NULL,
    app_version     TEXT NOT NULL,
    product_version TEXT NOT NULL,
    -- Source address the server observed (used for host grouping).
    peer_addr       TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    expires_at      TEXT NOT NULL,
    -- Set when an administrator revokes the lease. The row stays until expires_at so
    -- the client's next heartbeat learns why.
    revoked_at      TEXT
) STRICT;

CREATE INDEX leases_by_feature ON leases (product, feature);
