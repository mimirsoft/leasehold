// SPDX-License-Identifier: Apache-2.0

// Package keystore stores a vendor's per-customer key material (ADR-0007, decision D10).
//
// Each customer gets an independent license key (Ed25519, signs licenses), renewal key
// (Ed25519, signs renewal certificates), and sealing secret (32 bytes, baked into that
// customer's leaseholdd build). There is no master secret. Every secret lives in its
// own file, encrypted with age, so files can be stored and backed up separately.
//
// Layout:
//
//	<dir>/index.json                     public data only: vendor, encryption, public keys
//	<dir>/customers/<id>/license.key.age
//	<dir>/customers/<id>/renewal.key.age
//	<dir>/customers/<id>/seal.secret.age
//	<dir>/shared/...                     optional shared-key mode (no sealing secret)
//
// Encryption is either a passphrase (age scrypt) or a list of post-quantum age
// recipients ("age1pq...") stored in the index. In recipients mode new customers can be added without any secret; only
// signing needs an identity.
package keystore

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/mimirsoft/leasehold/pkg/license"
)

// Encryption modes.
const (
	ModePassphrase = "passphrase"
	ModeRecipients = "recipients"
)

// SharedID is the entry name used for shared-key mode.
const SharedID = "shared"

const indexFile = "index.json"

// Errors returned by this package.
var (
	ErrExists      = errors.New("keystore: already exists")
	ErrNotFound    = errors.New("keystore: not found")
	ErrCredentials = errors.New("keystore: cannot decrypt (wrong passphrase or identity)")
	ErrTampered    = errors.New("keystore: key file does not match the index")
)

var customerRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// Index is the plaintext index. It contains no secrets.
type Index struct {
	Format     int               `json:"format"`
	Vendor     string            `json:"vendor"`
	Encryption Encryption        `json:"encryption"`
	Customers  map[string]*Entry `json:"customers"`
	Shared     *Entry            `json:"shared,omitempty"`
}

// Encryption says how key files are encrypted.
type Encryption struct {
	Mode string `json:"mode"`
	// Recipients are post-quantum age recipient strings ("age1pq...").
	Recipients []string `json:"recipients,omitempty"`
}

// Entry holds one customer's public key material.
type Entry struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"created_at"`
	// LicensePublicKey is the "lhpub1:..." form embedded in that customer's builds.
	LicensePublicKey string            `json:"license_public_key"`
	LicenseKeyID     string            `json:"license_key_id"`
	RenewalKey       license.PublicKey `json:"renewal_key"`
	HasSealSecret    bool              `json:"has_seal_secret"`
}

// Credentials unlock (and, in passphrase mode, encrypt) key files.
type Credentials struct {
	Passphrase string
	Identities []age.Identity
	// WorkFactor overrides the scrypt work factor (log2 N) for new files. Zero uses
	// age's default; tests use a small value.
	WorkFactor int
}

// Keystore is an opened keystore directory.
type Keystore struct {
	dir   string
	index Index
}

// Init creates a new keystore in dir, which must not already contain one.
func Init(dir, vendor string, enc Encryption) (*Keystore, error) {
	if !regexp.MustCompile(`^[a-z0-9-]{2,64}$`).MatchString(vendor) {
		return nil, fmt.Errorf("keystore: invalid vendor id %q", vendor)
	}
	switch enc.Mode {
	case ModePassphrase:
		enc.Recipients = nil
	case ModeRecipients:
		if len(enc.Recipients) == 0 {
			return nil, errors.New("keystore: recipients mode needs at least one recipient")
		}
		if _, err := parseRecipients(enc.Recipients); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("keystore: unknown encryption mode %q", enc.Mode)
	}
	if _, err := os.Stat(filepath.Join(dir, indexFile)); err == nil {
		return nil, fmt.Errorf("%w: %s", ErrExists, dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	k := &Keystore{dir: dir, index: Index{Format: 1, Vendor: vendor, Encryption: enc, Customers: map[string]*Entry{}}}
	return k, k.saveIndex()
}

// Open opens an existing keystore.
func Open(dir string) (*Keystore, error) {
	data, err := os.ReadFile(filepath.Join(dir, indexFile)) //nolint:gosec // the keystore dir is chosen by the operator
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: no keystore in %s", ErrNotFound, dir)
	}
	if err != nil {
		return nil, err
	}
	k := &Keystore{dir: dir}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&k.index); err != nil {
		return nil, fmt.Errorf("keystore: index: %w", err)
	}
	if k.index.Format != 1 {
		return nil, fmt.Errorf("keystore: unsupported index format %d", k.index.Format)
	}
	if k.index.Customers == nil {
		k.index.Customers = map[string]*Entry{}
	}
	return k, nil
}

// Dir returns the keystore directory.
func (k *Keystore) Dir() string { return k.dir }

// Vendor returns the vendor id.
func (k *Keystore) Vendor() string { return k.index.Vendor }

// Encryption returns the encryption settings.
func (k *Keystore) Encryption() Encryption { return k.index.Encryption }

// Customers returns the customer ids, sorted.
func (k *Keystore) Customers() []string {
	ids := make([]string, 0, len(k.index.Customers))
	for id := range k.index.Customers {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// Entry returns a customer's public entry, or the shared entry for SharedID.
func (k *Keystore) Entry(id string) (*Entry, error) {
	e := k.index.Customers[id]
	if id == SharedID {
		e = k.index.Shared
	}
	if e == nil {
		return nil, fmt.Errorf("%w: customer %q", ErrNotFound, id)
	}
	return e, nil
}

// AddCustomer creates a customer's license key, renewal key, and sealing secret.
func (k *Keystore) AddCustomer(id string, creds Credentials) (*Entry, error) {
	if id == SharedID || !customerRe.MatchString(id) {
		return nil, fmt.Errorf("keystore: invalid customer id %q", id)
	}
	if _, ok := k.index.Customers[id]; ok {
		return nil, fmt.Errorf("%w: customer %q", ErrExists, id)
	}
	e, err := k.create(filepath.Join("customers", id), id, true, creds)
	if err != nil {
		return nil, err
	}
	k.index.Customers[id] = e
	return e, k.saveIndex()
}

// AddShared creates the shared license and renewal keys for shared-key mode.
func (k *Keystore) AddShared(creds Credentials) (*Entry, error) {
	if k.index.Shared != nil {
		return nil, fmt.Errorf("%w: shared key", ErrExists)
	}
	e, err := k.create(SharedID, SharedID, false, creds)
	if err != nil {
		return nil, err
	}
	k.index.Shared = e
	return e, k.saveIndex()
}

func (k *Keystore) create(rel, id string, seal bool, creds Credentials) (*Entry, error) {
	recipients, err := k.recipients(creds)
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(k.dir, rel)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	licPub, licSeed, err := newEd25519()
	if err != nil {
		return nil, err
	}
	renPub, renSeed, err := newEd25519()
	if err != nil {
		return nil, err
	}
	files := map[string]secretFile{
		"license.key.age": {Type: "license-key", Customer: id, Data: licSeed},
		"renewal.key.age": {Type: "renewal-key", Customer: id, Data: renSeed},
	}
	if seal {
		secret := make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return nil, err
		}
		files["seal.secret.age"] = secretFile{Type: "seal-secret", Customer: id, Data: secret}
	}
	for name, sf := range files {
		if err := writeSecret(filepath.Join(dir, name), sf, recipients); err != nil {
			return nil, err
		}
	}
	return &Entry{
		ID:               id,
		CreatedAt:        time.Now().UTC().Truncate(time.Second),
		LicensePublicKey: license.EncodePublicKey(licPub),
		LicenseKeyID:     license.KeyID(licPub),
		RenewalKey:       license.Ed25519Key(renPub),
		HasSealSecret:    seal,
	}, nil
}

// LicenseKey decrypts the license signing key of a customer (or SharedID).
func (k *Keystore) LicenseKey(id string, creds Credentials) (ed25519.PrivateKey, error) {
	e, err := k.Entry(id)
	if err != nil {
		return nil, err
	}
	seed, err := k.readSecret(id, "license.key.age", "license-key", creds)
	if err != nil {
		return nil, err
	}
	priv := ed25519.NewKeyFromSeed(seed)
	if license.EncodePublicKey(priv.Public().(ed25519.PublicKey)) != e.LicensePublicKey {
		return nil, fmt.Errorf("%w: license key of %q", ErrTampered, id)
	}
	return priv, nil
}

// RenewalKey decrypts the renewal signing key of a customer (or SharedID).
func (k *Keystore) RenewalKey(id string, creds Credentials) (ed25519.PrivateKey, error) {
	e, err := k.Entry(id)
	if err != nil {
		return nil, err
	}
	seed, err := k.readSecret(id, "renewal.key.age", "renewal-key", creds)
	if err != nil {
		return nil, err
	}
	priv := ed25519.NewKeyFromSeed(seed)
	if !license.Ed25519Key(priv.Public().(ed25519.PublicKey)).Equal(e.RenewalKey) {
		return nil, fmt.Errorf("%w: renewal key of %q", ErrTampered, id)
	}
	return priv, nil
}

// SealSecret decrypts a customer's sealing secret.
func (k *Keystore) SealSecret(id string, creds Credentials) ([]byte, error) {
	e, err := k.Entry(id)
	if err != nil {
		return nil, err
	}
	if !e.HasSealSecret {
		return nil, fmt.Errorf("%w: %q has no sealing secret", ErrNotFound, id)
	}
	return k.readSecret(id, "seal.secret.age", "seal-secret", creds)
}

func (k *Keystore) entryDir(id string) string {
	if id == SharedID {
		return filepath.Join(k.dir, SharedID)
	}
	return filepath.Join(k.dir, "customers", id)
}

// secretFile is the plaintext inside each age file. Type and Customer bind the
// secret to its place, so a key file copied over another customer's is detected.
type secretFile struct {
	Type     string `json:"type"`
	Customer string `json:"customer"`
	Data     []byte `json:"data"`
}

func (k *Keystore) readSecret(id, name, typ string, creds Credentials) ([]byte, error) {
	identities, err := k.identities(creds)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(filepath.Join(k.entryDir(id), name)) //nolint:gosec // built from the keystore dir and an id present in the index
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // read-only
	r, err := age.Decrypt(f, identities...)
	if err != nil {
		var noMatch *age.NoIdentityMatchError
		if errors.As(err, &noMatch) {
			return nil, ErrCredentials
		}
		return nil, fmt.Errorf("keystore: decrypt %s: %w", name, err)
	}
	plain, err := io.ReadAll(io.LimitReader(r, 64*1024))
	if err != nil {
		return nil, fmt.Errorf("keystore: decrypt %s: %w", name, err)
	}
	var sf secretFile
	if err := json.Unmarshal(plain, &sf); err != nil {
		return nil, fmt.Errorf("%w: %s", ErrTampered, name)
	}
	clear(plain)
	if sf.Type != typ || sf.Customer != id {
		return nil, fmt.Errorf("%w: %s holds %s for %q", ErrTampered, name, sf.Type, sf.Customer)
	}
	return sf.Data, nil
}

func writeSecret(path string, sf secretFile, recipients []age.Recipient) error {
	plain, err := json.Marshal(sf)
	if err != nil {
		return err
	}
	defer clear(plain)
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, recipients...)
	if err != nil {
		return err
	}
	if _, err := w.Write(plain); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	// O_EXCL: never overwrite an existing key file.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // path is built from the keystore dir and a validated id
	if err != nil {
		return err
	}
	if _, err := f.Write(buf.Bytes()); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func (k *Keystore) recipients(creds Credentials) ([]age.Recipient, error) {
	if k.index.Encryption.Mode == ModeRecipients {
		return parseRecipients(k.index.Encryption.Recipients)
	}
	if creds.Passphrase == "" {
		return nil, errors.New("keystore: a passphrase is required")
	}
	r, err := age.NewScryptRecipient(creds.Passphrase)
	if err != nil {
		return nil, err
	}
	if creds.WorkFactor > 0 {
		r.SetWorkFactor(creds.WorkFactor)
	}
	return []age.Recipient{r}, nil
}

func (k *Keystore) identities(creds Credentials) ([]age.Identity, error) {
	if k.index.Encryption.Mode == ModeRecipients {
		if len(creds.Identities) == 0 {
			return nil, errors.New("keystore: an age identity is required")
		}
		return creds.Identities, nil
	}
	if creds.Passphrase == "" {
		return nil, errors.New("keystore: a passphrase is required")
	}
	id, err := age.NewScryptIdentity(creds.Passphrase)
	if err != nil {
		return nil, err
	}
	return []age.Identity{id}, nil
}

func parseRecipients(list []string) ([]age.Recipient, error) {
	// Only post-quantum (ML-KEM-768 + X25519 hybrid, "age1pq...") recipients: keys
	// encrypted today must stay confidential for as long as the licenses they sign.
	rs, err := age.ParsePostQuantumRecipients(strings.NewReader(strings.Join(list, "\n")))
	if err != nil {
		return nil, fmt.Errorf("keystore: recipients: %w", err)
	}
	return rs, nil
}

func (k *Keystore) saveIndex() error {
	data, err := json.MarshalIndent(k.index, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(k.dir, ".index-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) //nolint:errcheck // no-op after a successful rename
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(k.dir, indexFile))
}

func newEd25519() (ed25519.PublicKey, []byte, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return pub, priv.Seed(), nil
}
