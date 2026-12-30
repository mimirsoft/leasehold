-- SPDX-License-Identifier: Apache-2.0
-- Initial schema. Times are RFC 3339 UTC strings. Later tasks add their own migrations;
-- never edit a migration that has shipped.

-- Small key/value settings (for example the clock high-water mark, task 11).
CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;

-- Vendor keys pinned by the reference build on first install (design §4). Vendor
-- builds have their keys compiled in and leave this empty.
CREATE TABLE vendor_keys (
    key_id     TEXT PRIMARY KEY,
    public_key TEXT NOT NULL,
    pinned_at  TEXT NOT NULL
) STRICT;

-- Installed licenses: one row per signed block, stored exactly as received, so it can
-- be re-verified at every start and served to clients byte for byte. Supersession is
-- not stored: it's derived from the signed "supersedes" lists of verified licenses.
CREATE TABLE licenses (
    license_id   TEXT PRIMARY KEY,
    block        BLOB NOT NULL,
    installed_at TEXT NOT NULL
) STRICT;
