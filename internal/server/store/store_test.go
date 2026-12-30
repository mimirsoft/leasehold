// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func open(t *testing.T, file string) *Store {
	t.Helper()
	s, err := Open(context.Background(), file)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestOpenMigratesAndConfigures(t *testing.T) {
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "leasehold.db")
	s := open(t, file)

	if v, err := s.SchemaVersion(ctx); err != nil || v != LatestVersion() || v < 1 {
		t.Fatalf("SchemaVersion = %d, %v; latest %d", v, err, LatestVersion())
	}
	pragmas := map[string]string{"journal_mode": "wal", "synchronous": "2", "foreign_keys": "1"}
	for p, want := range pragmas {
		var got string
		if err := s.db.QueryRowContext(ctx, "PRAGMA "+p).Scan(&got); err != nil || got != want {
			t.Errorf("PRAGMA %s = %q, %v; want %q", p, got, err, want)
		}
	}
	if fi, err := os.Stat(file); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("database mode = %v, %v; want 0600", fi.Mode().Perm(), err)
	}
}

func TestReopenKeepsData(t *testing.T) {
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "leasehold.db")
	at := time.Date(2027, 1, 2, 3, 4, 5, 6, time.UTC)

	s := open(t, file)
	if err := s.InstallLicense(ctx, "L1", []byte("block one"), at); err != nil {
		t.Fatal(err)
	}
	if err := s.InstallLicense(ctx, "L1", []byte("again"), at); !errors.Is(err, ErrExists) {
		t.Errorf("duplicate install = %v, want ErrExists", err)
	}
	if err := s.SetMeta(ctx, "k", "v1"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetMeta(ctx, "k", "v2"); err != nil {
		t.Fatal(err)
	}
	if err := s.PinVendorKey(ctx, "id1", "lhpub1:A", at); err != nil {
		t.Fatal(err)
	}
	if err := s.PinVendorKey(ctx, "id1", "lhpub1:A", at); err != nil {
		t.Errorf("re-pinning the same key: %v", err)
	}
	_ = s.Close()

	s = open(t, file) // migrations must be idempotent
	ls, err := s.Licenses(ctx)
	if err != nil || len(ls) != 1 || string(ls[0].Block) != "block one" || !ls[0].InstalledAt.Equal(at) {
		t.Fatalf("Licenses = %+v, %v", ls, err)
	}
	if n, _ := s.CountLicenses(ctx); n != 1 {
		t.Errorf("CountLicenses = %d", n)
	}
	if v, err := s.Meta(ctx, "k"); err != nil || v != "v2" {
		t.Errorf("Meta = %q, %v", v, err)
	}
	if _, err := s.Meta(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing meta = %v", err)
	}
	if keys, err := s.VendorKeys(ctx); err != nil || keys["id1"] != "lhpub1:A" || len(keys) != 1 {
		t.Errorf("VendorKeys = %v, %v", keys, err)
	}
}

func TestRefusesNewerSchema(t *testing.T) {
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "leasehold.db")
	s := open(t, file)
	if _, err := s.db.ExecContext(ctx, "PRAGMA user_version = 999"); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	if _, err := Open(ctx, file); !errors.Is(err, ErrTooNew) {
		t.Errorf("Open(newer schema) = %v, want ErrTooNew", err)
	}
}

func TestTightensLoosePermissions(t *testing.T) {
	file := filepath.Join(t.TempDir(), "leasehold.db")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	open(t, file)
	if fi, _ := os.Stat(file); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, want 0600", fi.Mode().Perm())
	}
}

func TestInstallBatch(t *testing.T) {
	ctx := context.Background()
	s := open(t, filepath.Join(t.TempDir(), "leasehold.db"))
	at := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	pins := []VendorKey{{KeyID: "k1", PublicKey: "lhpub1:A"}}
	if err := s.Install(ctx, pins, []LicenseBlock{{"L1", []byte("a")}, {"L2", []byte("b")}}, at); err != nil {
		t.Fatal(err)
	}
	// Identical re-install is fine.
	if err := s.Install(ctx, nil, []LicenseBlock{{"L1", []byte("a")}}, at); err != nil {
		t.Errorf("identical re-install: %v", err)
	}
	// A conflicting block aborts the whole batch, including its pins and new blocks.
	err := s.Install(ctx, []VendorKey{{KeyID: "k2", PublicKey: "lhpub1:B"}},
		[]LicenseBlock{{"L3", []byte("c")}, {"L1", []byte("different")}}, at)
	if !errors.Is(err, ErrExists) {
		t.Fatalf("conflicting install = %v, want ErrExists", err)
	}
	if n, _ := s.CountLicenses(ctx); n != 2 {
		t.Errorf("licenses after failed batch = %d, want 2", n)
	}
	if keys, _ := s.VendorKeys(ctx); len(keys) != 1 {
		t.Errorf("pins after failed batch = %v, want only k1", keys)
	}
}
