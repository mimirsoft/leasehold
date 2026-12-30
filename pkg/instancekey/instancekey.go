// SPDX-License-Identifier: Apache-2.0

// Package instancekey stores leaseholdd's instance key: the identity the vendor
// certifies in every license (docs/design/instance-key.md).
//
// The KeyStore interface hides how the private key is protected. Callers hold the
// private key only for short signing windows: Open, sign, Close. This lets a future TPM
// store sign without the key ever entering process memory.
package instancekey

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/mimirsoft/leasehold/internal/secmem"
	"github.com/mimirsoft/leasehold/pkg/hostid"
	"github.com/mimirsoft/leasehold/pkg/license"
)

// Errors returned by key stores.
var (
	ErrNoKey  = errors.New("instancekey: no instance key yet")
	ErrExists = errors.New("instancekey: an instance key already exists")
)

// Signer is an unlocked instance key. Close wipes it; it must not be used afterwards.
type Signer interface {
	crypto.Signer
	Close() error
}

// KeyStore creates and unlocks the instance key.
type KeyStore interface {
	// Public returns the instance public key, or ErrNoKey before Create.
	Public(ctx context.Context) (license.PublicKey, error)
	// Create generates the instance key, protects it (bound to host, where the store
	// supports it), and persists it. It fails with ErrExists if a key exists.
	Create(ctx context.Context, host *hostid.Fingerprint) (license.PublicKey, error)
	// Open unlocks the key for a short signing window.
	Open(ctx context.Context, host *hostid.Fingerprint) (Signer, error)
	// Kind describes the protection, for status output, e.g. "unsealed file".
	Kind() string
}

const (
	publicFile = "instance.pub"
	plainFile  = "instance.key"
)

// PlainFileStore keeps the Ed25519 seed in a 0600 file with no other protection. It's
// for development and tests until SealedStore (task 7a) exists; leaseholdd logs a
// warning when it's in use.
type PlainFileStore struct {
	Dir string
	mu  sync.Mutex
}

// Kind implements KeyStore.
func (s *PlainFileStore) Kind() string { return "unsealed file (development only)" }

// Public implements KeyStore.
func (s *PlainFileStore) Public(context.Context) (license.PublicKey, error) {
	return readPublic(s.Dir)
}

// Create implements KeyStore.
func (s *PlainFileStore) Create(_ context.Context, _ *hostid.Fingerprint) (license.PublicKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := readPublic(s.Dir); err == nil {
		return license.PublicKey{}, ErrExists
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return license.PublicKey{}, err
	}
	seed := priv.Seed()
	defer clear(seed)
	defer clear(priv)
	if err := writeExclusive(filepath.Join(s.Dir, plainFile), seed, 0o600); err != nil {
		return license.PublicKey{}, err
	}
	key := license.Ed25519Key(pub)
	// The public file is written last: its presence means the key is complete.
	if err := writePublic(s.Dir, key); err != nil {
		return license.PublicKey{}, err
	}
	return key, nil
}

// Open implements KeyStore.
func (s *PlainFileStore) Open(ctx context.Context, _ *hostid.Fingerprint) (Signer, error) {
	want, err := s.Public(ctx)
	if err != nil {
		return nil, err
	}
	seed, err := os.ReadFile(filepath.Join(s.Dir, plainFile))
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("instancekey: corrupt key file")
	}
	if !publicFromSeed(seed).Equal(want) {
		return nil, errors.New("instancekey: key file does not match instance.pub")
	}
	return newEdSigner(seed)
}

// edSigner holds an unlocked Ed25519 key in locked, non-dumpable memory (secmem) and
// wipes it on Close.
type edSigner struct {
	mu  sync.Mutex
	buf *secmem.Buffer
}

// newEdSigner derives the key from seed into protected memory. The caller clears seed.
func newEdSigner(seed []byte) (*edSigner, error) {
	priv := ed25519.NewKeyFromSeed(seed)
	defer clear(priv)
	buf, err := secmem.Copy(priv)
	if err != nil {
		return nil, err
	}
	return &edSigner{buf: buf}, nil
}

func (e *edSigner) key() ed25519.PrivateKey {
	if e.buf == nil {
		return nil
	}
	return ed25519.PrivateKey(e.buf.Bytes())
}

func (e *edSigner) Public() crypto.PublicKey {
	e.mu.Lock()
	defer e.mu.Unlock()
	if k := e.key(); k != nil {
		return k.Public()
	}
	return nil
}

func (e *edSigner) Sign(r io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	var sig []byte
	var err error
	if e.buf == nil || !e.buf.WithCopy(func(k []byte) { sig, err = ed25519.PrivateKey(k).Sign(r, msg, opts) }) {
		return nil, errors.New("instancekey: signer used after Close")
	}
	return sig, err
}

func (e *edSigner) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.buf.Destroy()
	e.buf = nil
	return nil
}

func readPublic(dir string) (license.PublicKey, error) {
	data, err := os.ReadFile(filepath.Join(dir, publicFile)) //nolint:gosec // inside the data dir
	if errors.Is(err, os.ErrNotExist) {
		return license.PublicKey{}, ErrNoKey
	}
	if err != nil {
		return license.PublicKey{}, err
	}
	var k license.PublicKey
	if err := json.Unmarshal(data, &k); err != nil {
		return license.PublicKey{}, fmt.Errorf("instancekey: %s: %w", publicFile, err)
	}
	if err := k.Validate(); err != nil {
		return license.PublicKey{}, fmt.Errorf("instancekey: %s: %w", publicFile, err)
	}
	return k, nil
}

func writePublic(dir string, k license.PublicKey) error {
	data, err := json.MarshalIndent(k, "", "  ")
	if err != nil {
		return err
	}
	return writeExclusive(filepath.Join(dir, publicFile), append(data, '\n'), 0o644)
}

// writeExclusive never overwrites: losing the instance key invalidates every license.
func writeExclusive(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode) //nolint:gosec // inside the data dir
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%w: %s", ErrExists, path)
		}
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
