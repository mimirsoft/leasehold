// SPDX-License-Identifier: Apache-2.0

package instancekey

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/mimirsoft/leasehold/pkg/hostid"
	"github.com/mimirsoft/leasehold/pkg/license"
)

// Threshold host sealing (docs/design/instance-key.md §4.2).
//
// The 32-byte seed of the instance key is S = S_t XOR S_s.
//
//   - S_t is split with Shamir into n "main" shares with threshold k = min_score, where
//     n is the capped weight of the bound components. Main shares are assigned to kinds:
//     a kind with m components of weight w and cap c gets t = 1..min(c, m*w) shares, and
//     main share t of that kind is itself split among the kind's m components with
//     threshold ceil(t/w). So j matching components of a kind recover exactly
//     min(c, j*w) main shares: the recovered count equals hostid.Match's score.
//   - S_s is encrypted under every strong component when the policy requires a strong
//     match, and is zero otherwise.
//
// Each component's sub-shares are encrypted with AES-256-GCM under
// HKDF-SHA256(secret, salt, "lh-seal-v1" ‖ vendor ‖ kind ‖ raw value). The raw value
// never leaves the host and isn't stored; the sealing secret is compiled into the
// vendor's leaseholdd build. Unsealing therefore needs this host's identifiers and the
// vendor's binary. The derived public key must equal instance.pub, which catches a
// wrong secret, tampering, and reconstruction from too few shares.

const (
	sealScheme = "lh-seal-v1"
	sealedName = "instance.sealed"
)

// ReferenceSecret is the sealing secret of the open-source reference build. It's public,
// so it binds the key to the host but protects nothing against someone who has the
// source; vendor builds use their own per-customer secret (ADR-0007).
var ReferenceSecret = func() []byte {
	s := sha256.Sum256([]byte("leasehold reference build: this sealing secret is public"))
	return s[:]
}()

// Errors from SealedStore.
var (
	ErrUnseal       = errors.New("instancekey: cannot unseal the instance key on this host")
	ErrNoComponents = errors.New("instancekey: no host identifiers to seal the instance key to")
	ErrPolicy       = errors.New("instancekey: policy can't be met by the available host identifiers")
)

// UnsealError explains a failed unseal without revealing identifier values.
type UnsealError struct {
	Score, Threshold     int
	StrongRequired       bool
	StrongMatched        bool
	Matched, Missing     map[string]int
	WrongSecretSuspected bool
}

func (e *UnsealError) Error() string {
	if e.WrongSecretSuspected {
		return ErrUnseal.Error() + ": identifiers match but nothing decrypts; this leaseholdd build has a different sealing secret than the one that sealed the key"
	}
	msg := fmt.Sprintf("%s: score %d, %d required", ErrUnseal, e.Score, e.Threshold)
	if e.StrongRequired && !e.StrongMatched {
		msg += ", and no strong identifier matched"
	}
	return msg + fmt.Sprintf(" (matched %v, changed %v)", e.Matched, e.Missing)
}

func (e *UnsealError) Unwrap() error { return ErrUnseal }

// SealedStore keeps the instance key sealed to the host and a sealing secret.
type SealedStore struct {
	Dir    string
	Vendor string
	// Secret is the sealing secret; nil means ReferenceSecret.
	Secret []byte
	// rand overrides crypto/rand (tests, for reproducible vectors).
	rand io.Reader
	mu   sync.Mutex
}

// Kind implements KeyStore.
func (s *SealedStore) Kind() string {
	if s.Secret == nil || bytes.Equal(s.Secret, ReferenceSecret) {
		return "sealed to host (reference build: the sealing secret is public)"
	}
	return "sealed to host and vendor secret"
}

func (s *SealedStore) secret() []byte {
	if s.Secret == nil {
		return ReferenceSecret
	}
	return s.Secret
}

func (s *SealedStore) rnd() io.Reader {
	if s.rand != nil {
		return s.rand
	}
	return rand.Reader
}

// Public implements KeyStore.
func (s *SealedStore) Public(context.Context) (license.PublicKey, error) {
	return readPublic(s.Dir)
}

// Create implements KeyStore. The key is sealed with the default policy for host's
// fingerprint; installing a license reseals it to that license's binding.
func (s *SealedStore) Create(_ context.Context, host *hostid.Fingerprint) (license.PublicKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := readPublic(s.Dir); err == nil {
		return license.PublicKey{}, ErrExists
	}
	if host == nil || len(host.Components) == 0 {
		return license.PublicKey{}, ErrNoComponents
	}
	seed := make([]byte, ed25519.SeedSize)
	defer clear(seed)
	if _, err := io.ReadFull(s.rnd(), seed); err != nil {
		return license.PublicKey{}, err
	}
	pub := publicFromSeed(seed)
	bound := host.Hashed(s.Vendor)
	sf, err := s.seal(seed, pub, host, bound, hostid.DefaultPolicy(bound))
	if err != nil {
		return license.PublicKey{}, err
	}
	data, err := json.MarshalIndent(sf, "", "  ")
	if err != nil {
		return license.PublicKey{}, err
	}
	if err := writeExclusive(filepath.Join(s.Dir, sealedName), append(data, '\n'), 0o600); err != nil {
		return license.PublicKey{}, err
	}
	if err := writePublic(s.Dir, pub); err != nil {
		return license.PublicKey{}, err
	}
	return pub, nil
}

// Open implements KeyStore.
func (s *SealedStore) Open(_ context.Context, host *hostid.Fingerprint) (Signer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sf, err := s.read()
	if err != nil {
		return nil, err
	}
	seed, err := s.unseal(sf, host)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	return &edSigner{priv: ed25519.NewKeyFromSeed(seed)}, nil
}

// Binding returns the components and policy the key is currently sealed to.
func (s *SealedStore) Binding(context.Context) ([]license.HostComponent, license.MatchPolicy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sf, err := s.read()
	if err != nil {
		return nil, license.MatchPolicy{}, err
	}
	return sf.Bound, license.MatchPolicy{MinScore: sf.Threshold, RequireStrong: sf.RequireStrong}, nil
}

// Reseal re-seals the key to a license's bound components and policy (design §4.2:
// reactivation re-seals). The key must unseal on host first, and only components that
// are both present on host and in bound are sealed to, so the seal can never drift away
// from what the vendor signed. The previous sealed file is kept as instance.sealed.prev.
func (s *SealedStore) Reseal(_ context.Context, host *hostid.Fingerprint, bound []license.HostComponent, policy license.MatchPolicy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, err := s.read()
	if err != nil {
		return err
	}
	seed, err := s.unseal(old, host)
	if err != nil {
		return err
	}
	defer clear(seed)
	sf, err := s.seal(seed, old.PublicKey, host, bound, policy)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(sf, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(s.Dir, sealedName)
	prev, err := os.ReadFile(path) //nolint:gosec // inside the data dir
	if err != nil {
		return err
	}
	if err := writeAtomic(path+".prev", prev); err != nil {
		return err
	}
	return writeAtomic(path, append(data, '\n'))
}

// sealedFile is instance.sealed. It holds no identifier values: Bound has the same
// salted hashes a license has, and the rest is ciphertext.
type sealedFile struct {
	Format    int               `json:"format"`
	Scheme    string            `json:"scheme"`
	Vendor    string            `json:"vendor"`
	PublicKey license.PublicKey `json:"public_key"`
	Salt      []byte            `json:"salt"`
	// Bound and the policy fields are what the key is sealed to (a license's binding).
	Bound         []license.HostComponent `json:"bound"`
	Threshold     int                     `json:"threshold"`
	RequireStrong bool                    `json:"require_strong"`
	Shares        []mainShare             `json:"shares"`
	Components    []sealedComponent       `json:"components"`
}

// mainShare describes main share Index: which kind holds it, and how many of that
// kind's components are needed to rebuild it.
type mainShare struct {
	Index int    `json:"index"`
	Kind  string `json:"kind"`
	Need  int    `json:"need"`
}

type sealedComponent struct {
	Kind       string `json:"kind"`
	Hash       string `json:"hash"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

// componentPlain is what each component's ciphertext holds.
type componentPlain struct {
	Shares []subShare `json:"shares"`
	Strong []byte     `json:"strong,omitempty"`
}

// subShare is component X's share of main share I.
type subShare struct {
	I int    `json:"i"`
	X byte   `json:"x"`
	Y []byte `json:"y"`
}

type rawComponent struct {
	kind, value, hash string
}

func (s *SealedStore) seal(seed []byte, pub license.PublicKey, host *hostid.Fingerprint, bound []license.HostComponent, policy license.MatchPolicy) (*sealedFile, error) {
	want := map[license.HostComponent]bool{}
	for _, b := range bound {
		want[b] = true
	}
	// The components to seal to: present on this host and in bound.
	byKind := map[string][]rawComponent{}
	for _, c := range host.Components {
		h := hostid.Hash(s.Vendor, c.Kind, c.Value)
		if want[license.HostComponent{Kind: c.Kind, Hash: h}] && hostid.Weight(c.Kind) > 0 {
			byKind[c.Kind] = append(byKind[c.Kind], rawComponent{c.Kind, c.Value, h})
		}
	}
	if len(byKind) == 0 {
		return nil, ErrNoComponents
	}
	sf := &sealedFile{
		Format: 1, Scheme: sealScheme, Vendor: s.Vendor, PublicKey: pub,
		Bound: slices.Clone(bound), Threshold: policy.MinScore, RequireStrong: policy.RequireStrong,
		Salt: make([]byte, 32),
	}
	if _, err := io.ReadFull(s.rnd(), sf.Salt); err != nil {
		return nil, err
	}

	var comps []rawComponent
	strongAvailable := false
	for _, kind := range slices.Sorted(maps.Keys(byKind)) {
		list := byKind[kind]
		slices.SortFunc(list, func(a, b rawComponent) int { return strings.Compare(a.hash, b.hash) })
		w := hostid.Weight(kind)
		for t := 1; t <= min(hostid.KindCap(kind), len(list)*w); t++ {
			sf.Shares = append(sf.Shares, mainShare{Index: len(sf.Shares) + 1, Kind: kind, Need: (t + w - 1) / w})
		}
		comps = append(comps, list...)
		strongAvailable = strongAvailable || w >= hostid.StrongWeight
	}
	n := len(sf.Shares)
	if policy.MinScore < 1 || policy.MinScore > n {
		return nil, fmt.Errorf("%w: needs score %d, but only %d is achievable", ErrPolicy, policy.MinScore, n)
	}
	if policy.RequireStrong && !strongAvailable {
		return nil, fmt.Errorf("%w: a strong identifier is required but none is present", ErrPolicy)
	}

	strong := make([]byte, len(seed))
	defer clear(strong)
	if policy.RequireStrong {
		if _, err := io.ReadFull(s.rnd(), strong); err != nil {
			return nil, err
		}
	}
	st := make([]byte, len(seed))
	defer clear(st)
	for i := range seed {
		st[i] = seed[i] ^ strong[i]
	}
	main, err := split(st, policy.MinScore, n, s.rnd())
	if err != nil {
		return nil, err
	}

	// Position of each component within its kind (1-based) for sub-share x values.
	plains := make([]componentPlain, len(comps))
	pos := map[string][]int{} // kind -> indices into comps
	for i, c := range comps {
		pos[c.kind] = append(pos[c.kind], i)
	}
	for _, ms := range sf.Shares {
		idx := pos[ms.Kind]
		subs, err := split(main[ms.Index-1].Y, ms.Need, len(idx), s.rnd())
		if err != nil {
			return nil, err
		}
		for j, ci := range idx {
			plains[ci].Shares = append(plains[ci].Shares, subShare{I: ms.Index, X: subs[j].X, Y: subs[j].Y})
		}
	}
	for i, c := range comps {
		if policy.RequireStrong && hostid.Weight(c.kind) >= hostid.StrongWeight {
			plains[i].Strong = strong
		}
		plain, err := json.Marshal(plains[i])
		if err != nil {
			return nil, err
		}
		aead, err := s.aead(sf.Salt, c.kind, c.value)
		if err != nil {
			return nil, err
		}
		nonce := make([]byte, aead.NonceSize())
		if _, err := io.ReadFull(s.rnd(), nonce); err != nil {
			return nil, err
		}
		sf.Components = append(sf.Components, sealedComponent{
			Kind: c.kind, Hash: c.hash, Nonce: nonce,
			Ciphertext: aead.Seal(nil, nonce, plain, aad(sf, i, c.kind, c.hash)),
		})
		clear(plain)
	}
	return sf, nil
}

func (s *SealedStore) unseal(sf *sealedFile, host *hostid.Fingerprint) ([]byte, error) {
	if err := s.check(sf); err != nil {
		return nil, err
	}
	current := map[license.HostComponent]string{}
	if host != nil {
		for _, c := range host.Components {
			current[license.HostComponent{Kind: c.Kind, Hash: hostid.Hash(s.Vendor, c.Kind, c.Value)}] = c.Value
		}
	}
	ue := &UnsealError{Threshold: sf.Threshold, StrongRequired: sf.RequireStrong, Matched: map[string]int{}, Missing: map[string]int{}}
	subs := map[int][]share{}
	var strong []byte
	present, decrypted := 0, 0
	for i, c := range sf.Components {
		value, ok := current[license.HostComponent{Kind: c.Kind, Hash: c.Hash}]
		if !ok {
			ue.Missing[c.Kind]++
			continue
		}
		present++
		aead, err := s.aead(sf.Salt, c.Kind, value)
		if err != nil {
			return nil, err
		}
		plain, err := aead.Open(nil, c.Nonce, c.Ciphertext, aad(sf, i, c.Kind, c.Hash))
		if err != nil {
			ue.Missing[c.Kind]++
			continue
		}
		var p componentPlain
		err = json.Unmarshal(plain, &p)
		clear(plain)
		if err != nil {
			return nil, fmt.Errorf("instancekey: sealed component %d: %w", i, err)
		}
		decrypted++
		ue.Matched[c.Kind]++
		for _, sh := range p.Shares {
			subs[sh.I] = append(subs[sh.I], share{X: sh.X, Y: sh.Y})
		}
		if len(p.Strong) == ed25519.SeedSize {
			strong, ue.StrongMatched = p.Strong, true
		}
	}

	var main []share
	for _, ms := range sf.Shares {
		if have := subs[ms.Index]; len(have) >= ms.Need {
			y, err := combine(have[:ms.Need])
			if err != nil {
				return nil, fmt.Errorf("instancekey: corrupt sealed file: %w", err)
			}
			main = append(main, share{X: byte(ms.Index), Y: y}) //nolint:gosec // check() limits indices to 1..255
		}
	}
	ue.Score = len(main)
	if present > 0 && decrypted == 0 {
		ue.WrongSecretSuspected = true
		return nil, ue
	}
	if ue.Score < sf.Threshold || (sf.RequireStrong && !ue.StrongMatched) {
		return nil, ue
	}
	seed, err := combine(main)
	if err != nil {
		return nil, fmt.Errorf("instancekey: corrupt sealed file: %w", err)
	}
	if sf.RequireStrong {
		for i := range seed {
			seed[i] ^= strong[i]
		}
	}
	if !publicFromSeed(seed).Equal(sf.PublicKey) {
		clear(seed)
		return nil, fmt.Errorf("%w: the sealed file is corrupt or doesn't belong to this instance key", ErrUnseal)
	}
	return seed, nil
}

// check validates the sealed file's structure, so a corrupt file fails cleanly.
func (s *SealedStore) check(sf *sealedFile) error {
	bad := func(msg string) error { return fmt.Errorf("instancekey: invalid sealed file: %s", msg) }
	switch {
	case sf.Format != 1 || sf.Scheme != sealScheme:
		return bad("unsupported format or scheme")
	case sf.Vendor != s.Vendor:
		return bad(fmt.Sprintf("sealed for vendor %q, this daemon serves %q", sf.Vendor, s.Vendor))
	case len(sf.Salt) != 32 || len(sf.Shares) == 0 || len(sf.Shares) > 255 || len(sf.Components) > 255:
		return bad("bad sizes")
	case sf.Threshold < 1 || sf.Threshold > len(sf.Shares):
		return bad("bad threshold")
	}
	if err := sf.PublicKey.Validate(); err != nil || sf.PublicKey.Alg != license.AlgEd25519 {
		return bad("bad public key")
	}
	for i, ms := range sf.Shares {
		if ms.Index != i+1 || ms.Need < 1 || ms.Need > 255 {
			return bad("bad share table")
		}
	}
	for _, c := range sf.Components {
		// GCM panics on a wrong nonce length, so this must be checked before Open.
		if len(c.Nonce) != gcmNonceSize || c.Kind == "" || c.Hash == "" {
			return bad("bad component")
		}
	}
	return nil
}

// gcmNonceSize is the standard AES-GCM nonce size used by cipher.NewGCM.
const gcmNonceSize = 12

func (s *SealedStore) read() (*sealedFile, error) {
	pub, err := readPublic(s.Dir)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Join(s.Dir, sealedName)) //nolint:gosec // inside the data dir
	if err != nil {
		return nil, err
	}
	var sf sealedFile
	if err := json.Unmarshal(data, &sf); err != nil {
		return nil, fmt.Errorf("instancekey: %s: %w", sealedName, err)
	}
	if !sf.PublicKey.Equal(pub) {
		return nil, fmt.Errorf("instancekey: %s does not match %s", sealedName, publicFile)
	}
	return &sf, nil
}

func (s *SealedStore) aead(salt []byte, kind, value string) (cipher.AEAD, error) {
	info := sealScheme + "\x00" + s.Vendor + "\x00" + kind + "\x00" + value
	key, err := hkdf.Key(sha256.New, s.secret(), salt, info, 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// aad binds each ciphertext to its file, position, and component, so ciphertexts can't
// be moved between components or between sealed files.
func aad(sf *sealedFile, i int, kind, hash string) []byte {
	return []byte(sealScheme + "\x00" + sf.Vendor + "\x00" + sf.PublicKey.ID() + "\x00" +
		base64.StdEncoding.EncodeToString(sf.Salt) + "\x00" + strconv.Itoa(i) + "\x00" + kind + "\x00" + hash)
}

func publicFromSeed(seed []byte) license.PublicKey {
	priv := ed25519.NewKeyFromSeed(seed)
	defer clear(priv)
	return license.Ed25519Key(priv.Public().(ed25519.PublicKey))
}

func writeAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) //nolint:errcheck // no-op after rename
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
