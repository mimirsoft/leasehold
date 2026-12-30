// SPDX-License-Identifier: Apache-2.0

// Package store is leaseholdd's SQLite database (pure Go, modernc.org/sqlite).
//
// The database runs in WAL mode with synchronous=FULL: a granted seat must survive a
// power loss, or a restart could hand the same seat out twice. One connection is used,
// so writes are serialized without SQLITE_BUSY handling. Schema changes are numbered SQL
// files in migrations/, applied in order and recorded in PRAGMA user_version.
package store

import (
	"bytes"
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite" // registers the "sqlite" driver
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// Errors returned by this package.
var (
	ErrExists   = errors.New("store: already exists")
	ErrNotFound = errors.New("store: not found")
	ErrTooNew   = errors.New("store: database was written by a newer leaseholdd")
)

// Store is an open database.
type Store struct {
	db *sql.DB

	chainMu sync.Mutex // serializes chain appends
	head    atomic.Pointer[Position]
}

type migration struct {
	version int
	name    string
	sql     string
}

func migrations() ([]migration, error) {
	entries, err := fs.ReadDir(migrationFS, "migrations")
	if err != nil {
		return nil, err
	}
	var out []migration
	for _, e := range entries {
		num, _, ok := strings.Cut(e.Name(), "_")
		v, err := strconv.Atoi(num)
		if !ok || err != nil || v <= 0 {
			return nil, fmt.Errorf("store: bad migration name %q", e.Name())
		}
		data, err := migrationFS.ReadFile(path.Join("migrations", e.Name()))
		if err != nil {
			return nil, err
		}
		out = append(out, migration{version: v, name: e.Name(), sql: string(data)})
	}
	slices.SortFunc(out, func(a, b migration) int { return a.version - b.version })
	for i, m := range out {
		if m.version != i+1 {
			return nil, fmt.Errorf("store: migrations must be numbered 1..n without gaps, found %s", m.name)
		}
	}
	return out, nil
}

// LatestVersion is the schema version this build migrates to.
func LatestVersion() int {
	ms, err := migrations()
	if err != nil {
		return 0
	}
	return len(ms)
}

// Open opens (creating if needed) the database at file and migrates it.
func Open(ctx context.Context, file string) (*Store, error) {
	// Create the file ourselves so it's 0600 from the start; SQLite gives its -wal and
	// -shm files the same permissions.
	f, err := os.OpenFile(file, os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // path comes from the operator's data_dir
	if err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	if err := os.Chmod(file, 0o600); err != nil {
		return nil, err
	}
	dsn := "file:" + file + "?_txlock=immediate" +
		"&_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)" +
		"&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if err := s.migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := s.loadHead(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// SchemaVersion returns the database's schema version.
func (s *Store) SchemaVersion(ctx context.Context) (int, error) {
	var v int
	err := s.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v)
	return v, err
}

func (s *Store) migrate(ctx context.Context) error {
	ms, err := migrations()
	if err != nil {
		return err
	}
	current, err := s.SchemaVersion(ctx)
	if err != nil {
		return err
	}
	if current > len(ms) {
		return fmt.Errorf("%w (schema %d, this build knows %d); refusing to downgrade", ErrTooNew, current, len(ms))
	}
	for _, m := range ms[current:] {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, m.sql); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("store: migration %s: %w", m.name, err)
		}
		// PRAGMA can't take parameters; the version is an int from our own file names.
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", m.version)); err != nil {
			_ = tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("store: migration %s: %w", m.name, err)
		}
	}
	return nil
}

func formatTime(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func parseTime(s string) (time.Time, error) { return time.Parse(time.RFC3339Nano, s) }

// Meta returns a setting, or ErrNotFound.
func (s *Store) Meta(ctx context.Context, key string) (string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, "SELECT value FROM meta WHERE key = ?", key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("%w: meta %q", ErrNotFound, key)
	}
	return v, err
}

// SetMeta stores a setting.
func (s *Store) SetMeta(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx,
		"INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value", key, value)
	return err
}

// PinVendorKey records a trusted vendor key (reference build only). Pinning the same
// key again is a no-op.
func (s *Store) PinVendorKey(ctx context.Context, keyID, publicKey string, at time.Time) error {
	_, err := s.db.ExecContext(ctx,
		"INSERT INTO vendor_keys (key_id, public_key, pinned_at) VALUES (?, ?, ?) ON CONFLICT (key_id) DO NOTHING",
		keyID, publicKey, formatTime(at))
	return err
}

// VendorKeys returns the pinned vendor keys by key id.
func (s *Store) VendorKeys(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT key_id, public_key FROM vendor_keys")
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck // read-only
	out := map[string]string{}
	for rows.Next() {
		var id, pub string
		if err := rows.Scan(&id, &pub); err != nil {
			return nil, err
		}
		out[id] = pub
	}
	return out, rows.Err()
}

// InstalledLicense is one stored license block.
type InstalledLicense struct {
	LicenseID   string
	Block       []byte
	InstalledAt time.Time
}

// VendorKey is a vendor key to pin.
type VendorKey struct {
	KeyID, PublicKey string
}

// LicenseBlock is a verified license block to install.
type LicenseBlock struct {
	LicenseID string
	Block     []byte
}

// Install pins keys and stores license blocks in one transaction: a license file is
// installed completely or not at all. Re-installing an identical block is a no-op;
// a different block under an existing license id is ErrExists.
// The installed license ids are recorded in the event chain.
func (s *Store) Install(ctx context.Context, pins []VendorKey, blocks []LicenseBlock, at time.Time) error {
	ids := make([]string, 0, len(blocks))
	for _, b := range blocks {
		ids = append(ids, b.LicenseID)
	}
	_, err := s.write(ctx, &Event{Kind: "license.install", At: at, Data: map[string]any{"license_ids": ids}}, func(tx *sql.Tx) error {
		return install(ctx, tx, pins, blocks, at)
	})
	return err
}

func install(ctx context.Context, tx *sql.Tx, pins []VendorKey, blocks []LicenseBlock, at time.Time) error {
	for _, k := range pins {
		if _, err := tx.ExecContext(ctx,
			"INSERT INTO vendor_keys (key_id, public_key, pinned_at) VALUES (?, ?, ?) ON CONFLICT (key_id) DO NOTHING",
			k.KeyID, k.PublicKey, formatTime(at)); err != nil {
			return err
		}
	}
	for _, b := range blocks {
		var existing []byte
		err := tx.QueryRowContext(ctx, "SELECT block FROM licenses WHERE license_id = ?", b.LicenseID).Scan(&existing)
		switch {
		case err == nil && !bytes.Equal(existing, b.Block):
			return fmt.Errorf("%w: a different license with id %s is installed", ErrExists, b.LicenseID)
		case err == nil:
			continue // identical re-install
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}
		if _, err := tx.ExecContext(ctx,
			"INSERT INTO licenses (license_id, block, installed_at) VALUES (?, ?, ?)", b.LicenseID, b.Block, formatTime(at)); err != nil {
			return err
		}
	}
	return nil
}

// InstallLicense stores a verified license block.
func (s *Store) InstallLicense(ctx context.Context, licenseID string, block []byte, at time.Time) error {
	_, err := s.db.ExecContext(ctx,
		"INSERT INTO licenses (license_id, block, installed_at) VALUES (?, ?, ?)", licenseID, block, formatTime(at))
	if err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed") {
		return fmt.Errorf("%w: license %s", ErrExists, licenseID)
	}
	return err
}

// Licenses returns all installed licenses, oldest first.
func (s *Store) Licenses(ctx context.Context) ([]InstalledLicense, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT license_id, block, installed_at FROM licenses ORDER BY installed_at, license_id")
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []InstalledLicense
	for rows.Next() {
		var l InstalledLicense
		var at string
		if err := rows.Scan(&l.LicenseID, &l.Block, &at); err != nil {
			return nil, err
		}
		if l.InstalledAt, err = parseTime(at); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// CountLicenses returns the number of installed licenses.
func (s *Store) CountLicenses(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM licenses").Scan(&n)
	return n, err
}

// Lease is one persisted lease (migration 0002).
type Lease struct {
	LeaseID        string
	LicenseID      string
	Product        string
	Feature        string
	Count          int
	SeatKey        string
	ClientNonce    []byte
	ClientUser     string
	ClientHost     string
	ClientPID      uint32
	AppVersion     string
	ProductVersion string
	PeerAddr       string
	CreatedAt      time.Time
	ExpiresAt      time.Time
	RevokedAt      *time.Time
}

// Leases returns every stored lease, oldest first.
func (s *Store) Leases(ctx context.Context) ([]Lease, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT lease_id, license_id, product, feature, count, seat_key,
		client_nonce, client_user, client_host, client_pid, app_version, product_version, peer_addr,
		created_at, expires_at, revoked_at FROM leases ORDER BY created_at, lease_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []Lease
	for rows.Next() {
		var l Lease
		var created, expires string
		var revoked sql.NullString
		if err := rows.Scan(&l.LeaseID, &l.LicenseID, &l.Product, &l.Feature, &l.Count, &l.SeatKey,
			&l.ClientNonce, &l.ClientUser, &l.ClientHost, &l.ClientPID, &l.AppVersion, &l.ProductVersion,
			&l.PeerAddr, &created, &expires, &revoked); err != nil {
			return nil, err
		}
		if l.CreatedAt, err = parseTime(created); err != nil {
			return nil, err
		}
		if l.ExpiresAt, err = parseTime(expires); err != nil {
			return nil, err
		}
		if revoked.Valid {
			t, err := parseTime(revoked.String)
			if err != nil {
				return nil, err
			}
			l.RevokedAt = &t
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// InsertLease stores a new lease and records ev with it.
func (s *Store) InsertLease(ctx context.Context, l *Lease, ev Event) (Position, error) {
	pos, err := s.write(ctx, &ev, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO leases (lease_id, license_id, product, feature, count,
			seat_key, client_nonce, client_user, client_host, client_pid, app_version, product_version,
			peer_addr, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			l.LeaseID, l.LicenseID, l.Product, l.Feature, l.Count, l.SeatKey, l.ClientNonce, l.ClientUser,
			l.ClientHost, l.ClientPID, l.AppVersion, l.ProductVersion, l.PeerAddr,
			formatTime(l.CreatedAt), formatTime(l.ExpiresAt))
		if err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return fmt.Errorf("%w: lease %s", ErrExists, l.LeaseID)
		}
		return err
	})
	return pos, err
}

// RenewLease records a renewal: the new expiry and the license now granting the seat.
// Renewals aren't chain events; the renewed token carries the current head.
func (s *Store) RenewLease(ctx context.Context, leaseID, licenseID string, expires time.Time) error {
	_, err := s.write(ctx, nil, func(tx *sql.Tx) error {
		return updateOne(ctx, tx, "UPDATE leases SET license_id = ?, expires_at = ? WHERE lease_id = ?",
			licenseID, formatTime(expires), leaseID)
	})
	return err
}

// RevokeLease marks a lease revoked and records ev.
func (s *Store) RevokeLease(ctx context.Context, leaseID string, at time.Time, ev Event) error {
	_, err := s.write(ctx, &ev, func(tx *sql.Tx) error {
		return updateOne(ctx, tx, "UPDATE leases SET revoked_at = ? WHERE lease_id = ?", formatTime(at), leaseID)
	})
	return err
}

func updateOne(ctx context.Context, tx *sql.Tx, query string, args ...any) error {
	res, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return fmt.Errorf("%w: lease %v", ErrNotFound, args[len(args)-1])
	}
	return nil
}

// DeleteLeases removes leases in one transaction and records ev with them. Missing ids
// are ignored. Nothing is written for an empty list.
func (s *Store) DeleteLeases(ctx context.Context, ev Event, ids ...string) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := s.write(ctx, &ev, func(tx *sql.Tx) error {
		for _, id := range ids {
			if _, err := tx.ExecContext(ctx, "DELETE FROM leases WHERE lease_id = ?", id); err != nil {
				return err
			}
		}
		return nil
	})
	return err
}
