// SPDX-License-Identifier: Apache-2.0

package keystore

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"filippo.io/age"

	"github.com/mimirsoft/leasehold/pkg/license"
)

// Low scrypt cost keeps tests fast; real keystores use age's default.
var creds = Credentials{Passphrase: "correct horse battery staple", WorkFactor: 10}

func TestPassphraseKeystore(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ks")
	k, err := Init(dir, "acme", Encryption{Mode: ModePassphrase})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Init(dir, "acme", Encryption{Mode: ModePassphrase}); !errors.Is(err, ErrExists) {
		t.Errorf("second Init = %v, want ErrExists", err)
	}
	e, err := k.AddCustomer("cust-1234", creds)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.AddCustomer("cust-1234", creds); !errors.Is(err, ErrExists) {
		t.Errorf("duplicate customer = %v, want ErrExists", err)
	}
	for _, bad := range []string{"", "a b", "../x", SharedID} {
		if _, err := k.AddCustomer(bad, creds); err == nil {
			t.Errorf("AddCustomer(%q) accepted", bad)
		}
	}

	// Reopen from disk, as a later lh-vendor run would.
	k, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if k.Vendor() != "acme" || len(k.Customers()) != 1 {
		t.Fatalf("reopened keystore: vendor %q customers %v", k.Vendor(), k.Customers())
	}
	priv, err := k.LicenseKey("cust-1234", creds)
	if err != nil {
		t.Fatal(err)
	}
	if license.EncodePublicKey(priv.Public().(ed25519.PublicKey)) != e.LicensePublicKey {
		t.Error("license key doesn't match index")
	}
	if _, err := k.RenewalKey("cust-1234", creds); err != nil {
		t.Error(err)
	}
	if s, err := k.SealSecret("cust-1234", creds); err != nil || len(s) != 32 {
		t.Errorf("SealSecret = %d bytes, %v", len(s), err)
	}
	if _, err := k.LicenseKey("cust-1234", Credentials{Passphrase: "wrong"}); !errors.Is(err, ErrCredentials) {
		t.Errorf("wrong passphrase = %v, want ErrCredentials", err)
	}
	if _, err := k.LicenseKey("nobody", creds); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown customer = %v, want ErrNotFound", err)
	}

	for _, p := range []string{dir, filepath.Join(dir, "customers", "cust-1234")} {
		if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o700 {
			t.Errorf("%s mode %v, want 0700", p, fi.Mode().Perm())
		}
	}
	if fi, _ := os.Stat(filepath.Join(dir, "customers", "cust-1234", "license.key.age")); fi.Mode().Perm() != 0o600 {
		t.Errorf("key file mode %v, want 0600", fi.Mode().Perm())
	}
}

func TestSwappedKeyFileDetected(t *testing.T) {
	dir := t.TempDir()
	k, err := Init(dir, "acme", Encryption{Mode: ModePassphrase})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"cust-a", "cust-b"} {
		if _, err := k.AddCustomer(id, creds); err != nil {
			t.Fatal(err)
		}
	}
	// Copy A's license key over B's: B must not silently sign with A's key.
	a := filepath.Join(dir, "customers", "cust-a", "license.key.age")
	b := filepath.Join(dir, "customers", "cust-b", "license.key.age")
	data, _ := os.ReadFile(a)
	if err := os.WriteFile(b, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := k.LicenseKey("cust-b", creds); !errors.Is(err, ErrTampered) {
		t.Errorf("swapped key file = %v, want ErrTampered", err)
	}
	// A renewal key file in the license key's place is also caught.
	data, _ = os.ReadFile(filepath.Join(dir, "customers", "cust-a", "renewal.key.age"))
	if err := os.WriteFile(a, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := k.LicenseKey("cust-a", creds); !errors.Is(err, ErrTampered) {
		t.Errorf("wrong key type = %v, want ErrTampered", err)
	}
}

func TestRecipientsKeystore(t *testing.T) {
	id1, _ := age.GenerateHybridIdentity()
	id2, _ := age.GenerateHybridIdentity()
	outsider, _ := age.GenerateHybridIdentity()
	dir := t.TempDir()
	k, err := Init(dir, "acme", Encryption{Mode: ModeRecipients, Recipients: []string{
		id1.Recipient().String(), id2.Recipient().String(),
	}})
	if err != nil {
		t.Fatal(err)
	}
	// Adding customers needs no secret in recipients mode.
	if _, err := k.AddCustomer("cust-1", Credentials{}); err != nil {
		t.Fatal(err)
	}
	if _, err := k.AddShared(Credentials{}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []age.Identity{id1, id2} {
		if _, err := k.LicenseKey("cust-1", Credentials{Identities: []age.Identity{id}}); err != nil {
			t.Errorf("recipient could not decrypt: %v", err)
		}
	}
	if _, err := k.LicenseKey("cust-1", Credentials{Identities: []age.Identity{outsider}}); !errors.Is(err, ErrCredentials) {
		t.Errorf("outsider = %v, want ErrCredentials", err)
	}
	if _, err := k.LicenseKey(SharedID, Credentials{Identities: []age.Identity{id1}}); err != nil {
		t.Errorf("shared key: %v", err)
	}
	if _, err := k.SealSecret(SharedID, Credentials{Identities: []age.Identity{id1}}); !errors.Is(err, ErrNotFound) {
		t.Errorf("shared mode has no sealing secret, got %v", err)
	}
}

func TestInitValidation(t *testing.T) {
	for name, enc := range map[string]Encryption{
		"unknown mode":  {Mode: "rot13"},
		"no recipients": {Mode: ModeRecipients},
		"bad recipient": {Mode: ModeRecipients, Recipients: []string{"age1notvalid"}},
		// A valid classic X25519 recipient (from the age README): not post-quantum.
		"x25519 recipient": {Mode: ModeRecipients, Recipients: []string{"age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"}},
	} {
		if _, err := Init(t.TempDir(), "acme", enc); err == nil {
			t.Errorf("%s: Init accepted", name)
		}
	}
	if _, err := Init(t.TempDir(), "ACME", Encryption{Mode: ModePassphrase}); err == nil {
		t.Error("Init accepted an invalid vendor id")
	}
	if _, err := Open(t.TempDir()); !errors.Is(err, ErrNotFound) {
		t.Errorf("Open(empty dir) = %v, want ErrNotFound", err)
	}
}
