// SPDX-License-Identifier: Apache-2.0

package instancekey

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	mrand "math/rand/v2"
	"os"
	"path/filepath"
	"testing"

	"github.com/mimirsoft/leasehold/internal/hostidfixture"
	"github.com/mimirsoft/leasehold/pkg/hostid"
	"github.com/mimirsoft/leasehold/pkg/license"
)

const vendor = "acme"

var vendorSecret = func() []byte { s := sha256.Sum256([]byte("test vendor secret")); return s[:] }()

func fixture(t testing.TB, name string) *hostid.Fingerprint {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("../../testdata/hostid", name+".txt"))
	if err != nil {
		t.Fatal(err)
	}
	f, err := hostidfixture.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	f.Privileged = true
	fp, err := hostid.Collect(hostid.Source{FS: f, PermAddr: f.PermAddr, Getenv: f.Getenv})
	if err != nil {
		t.Fatal(err)
	}
	return fp
}

// changed returns fp with the components selected by mask replaced.
func changed(fp *hostid.Fingerprint, mask int) *hostid.Fingerprint {
	out := &hostid.Fingerprint{Platform: fp.Platform}
	for i, c := range fp.Components {
		if mask&(1<<i) != 0 {
			c.Value = "replaced-" + c.Value
		}
		out.Components = append(out.Components, c)
	}
	return out
}

func newStore(t testing.TB) *SealedStore {
	return &SealedStore{Dir: t.TempDir(), Vendor: vendor, Secret: vendorSecret}
}

func TestSealedRoundTrip(t *testing.T) {
	ctx := context.Background()
	host := fixture(t, "x86-baremetal-nvme")
	s := newStore(t)
	pub, err := s.Create(ctx, host)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create(ctx, host); !errors.Is(err, ErrExists) {
		t.Errorf("second Create = %v", err)
	}
	signer, err := s.Open(ctx, host)
	if err != nil {
		t.Fatal(err)
	}
	defer signer.Close() //nolint:errcheck // test
	_, sig, err := license.SignWith(signer, []byte("m"))
	if err != nil || pub.Verify([]byte("m"), sig) != nil {
		t.Fatalf("unsealed key doesn't match the public key: %v", err)
	}
	if fi, _ := os.Stat(filepath.Join(s.Dir, sealedName)); fi.Mode().Perm() != 0o600 {
		t.Errorf("sealed file mode %v", fi.Mode().Perm())
	}
	// The sealed file must not contain any raw identifier.
	data, _ := os.ReadFile(filepath.Join(s.Dir, sealedName))
	for _, c := range host.Components {
		if bytes.Contains(data, []byte(c.Value)) {
			t.Errorf("sealed file contains raw %s value", c.Kind)
		}
	}
	bound, policy, err := s.Binding(ctx)
	if err != nil || len(bound) != len(host.Hashed(vendor)) || policy.MinScore != 9 || !policy.RequireStrong {
		t.Errorf("Binding = %d components, %+v, %v", len(bound), policy, err)
	}
}

// TestSealMatchesHostidExactly is the central property: for every combination of
// changed identifiers, the key unseals exactly when hostid.Match accepts the host.
func TestSealMatchesHostidExactly(t *testing.T) {
	policies := []func(total int, bound []license.HostComponent) license.MatchPolicy{
		func(_ int, b []license.HostComponent) license.MatchPolicy { return hostid.DefaultPolicy(b) },
		func(int, []license.HostComponent) license.MatchPolicy { return license.MatchPolicy{MinScore: 3} },
		func(total int, _ []license.HostComponent) license.MatchPolicy {
			return license.MatchPolicy{MinScore: total, RequireStrong: true}
		},
	}
	for _, name := range []string{"x86-baremetal-nvme", "x86-mdraid1", "x86-sata-lvm-luks", "arm64-rpi"} {
		host := fixture(t, name)
		bound := host.Hashed(vendor)
		total := hostid.Match(license.HostID{Components: bound}, nil).Total
		for pi, mkPolicy := range policies {
			policy := mkPolicy(total, bound)
			s := newStore(t)
			seed := bytes.Repeat([]byte{7}, 32)
			sf, err := s.seal(seed, publicFromSeed(seed), host, bound, policy)
			if err != nil {
				t.Fatalf("%s policy %d: seal: %v", name, pi, err)
			}
			n := len(host.Components)
			for mask := 0; mask < 1<<n; mask++ {
				h := changed(host, mask)
				m := hostid.Match(license.HostID{Components: bound, Policy: policy}, h.Hashed(vendor))
				got, err := s.unseal(sf, h)
				var ue *UnsealError
				switch {
				case m.OK && (err != nil || !bytes.Equal(got, seed)):
					t.Fatalf("%s policy %+v mask %b: license matches (score %d) but unseal failed: %v", name, policy, mask, m.Score, err)
				case !m.OK && err == nil:
					t.Fatalf("%s policy %+v mask %b: license doesn't match (score %d) but unseal succeeded", name, policy, mask, m.Score)
				case !m.OK && errors.As(err, &ue) && ue.Score != m.Score:
					t.Fatalf("%s mask %b: unseal score %d, hostid score %d", name, mask, ue.Score, m.Score)
				}
			}
		}
	}
}

func TestWrongSecretAndWrongHost(t *testing.T) {
	ctx := context.Background()
	host := fixture(t, "x86-baremetal-nvme")
	s := newStore(t)
	if _, err := s.Create(ctx, host); err != nil {
		t.Fatal(err)
	}
	// The open-source reference build (public secret) can't open a vendor build's key.
	ref := &SealedStore{Dir: s.Dir, Vendor: vendor}
	_, err := ref.Open(ctx, host)
	var ue *UnsealError
	if !errors.As(err, &ue) || !ue.WrongSecretSuspected {
		t.Errorf("reference build opening a vendor-sealed key: %v", err)
	}
	// The data directory copied to other hardware yields nothing.
	if _, err := s.Open(ctx, fixture(t, "x86-sata-lvm-luks")); !errors.Is(err, ErrUnseal) {
		t.Errorf("open on another host: %v", err)
	}
	// Another vendor's daemon refuses the file outright.
	if _, err := (&SealedStore{Dir: s.Dir, Vendor: "globex", Secret: vendorSecret}).Open(ctx, host); err == nil {
		t.Error("another vendor's daemon opened the key")
	}
}

func TestReseal(t *testing.T) {
	ctx := context.Background()
	host := fixture(t, "x86-baremetal-nvme")
	s := newStore(t)
	pub, err := s.Create(ctx, host)
	if err != nil {
		t.Fatal(err)
	}
	// Motherboard replaced: 8 of 15, below the default 9.
	newBoard := &hostid.Fingerprint{}
	for _, c := range host.Components {
		if c.Kind == hostid.KindSMBIOSUUID || c.Kind == hostid.KindSystemSerial {
			c.Value = "new-" + c.Value
		}
		newBoard.Components = append(newBoard.Components, c)
	}
	if _, err := s.Open(ctx, newBoard); !errors.Is(err, ErrUnseal) {
		t.Fatalf("motherboard swap under the default policy: %v", err)
	}
	// The vendor issued a license with a more lenient policy; installing it reseals.
	lenient := license.MatchPolicy{MinScore: 7, RequireStrong: true}
	if err := s.Reseal(ctx, host, host.Hashed(vendor), lenient); err != nil {
		t.Fatal(err)
	}
	signer, err := s.Open(ctx, newBoard)
	if err != nil {
		t.Fatalf("after reseal to min 7: %v", err)
	}
	_ = signer.Close()
	if p, _ := s.Public(ctx); !p.Equal(pub) {
		t.Error("reseal changed the public key")
	}
	if _, err := os.Stat(filepath.Join(s.Dir, sealedName+".prev")); err != nil {
		t.Errorf("previous sealed file not kept: %v", err)
	}
	// Resealing requires unsealing on the current host first.
	if err := s.Reseal(ctx, fixture(t, "x86-sata-lvm-luks"), host.Hashed(vendor), lenient); !errors.Is(err, ErrUnseal) {
		t.Errorf("reseal from another host: %v", err)
	}
	// Policies that the host can't meet are refused rather than locking the key.
	if err := s.Reseal(ctx, host, host.Hashed(vendor), license.MatchPolicy{MinScore: 99}); !errors.Is(err, ErrPolicy) {
		t.Errorf("impossible policy: %v", err)
	}
}

func TestCreateWithoutComponents(t *testing.T) {
	if _, err := newStore(t).Create(context.Background(), &hostid.Fingerprint{}); !errors.Is(err, ErrNoComponents) {
		t.Errorf("Create with no components: %v", err)
	}
}

// TestCorruptSealedFiles checks that the sealed file's header is not trusted: the real
// threshold is the polynomial's degree, baked into the shares, and the derived key must
// match instance.pub. The key is resealed to need every share (15 of 15), so any
// tampering that loses or forges a share must fail.
func TestCorruptSealedFiles(t *testing.T) {
	ctx := context.Background()
	host := fixture(t, "x86-baremetal-nvme")
	s := newStore(t)
	if _, err := s.Create(ctx, host); err != nil {
		t.Fatal(err)
	}
	if err := s.Reseal(ctx, host, host.Hashed(vendor), license.MatchPolicy{MinScore: 15, RequireStrong: true}); err != nil {
		t.Fatal(err)
	}
	oneMACShort := &hostid.Fingerprint{}
	for _, c := range host.Components {
		if c.Kind == hostid.KindMAC && c.Value == "b4:96:91:aa:bb:02" {
			c.Value = "replaced"
		}
		oneMACShort.Components = append(oneMACShort.Components, c)
	}
	path := filepath.Join(s.Dir, sealedName)
	orig, _ := os.ReadFile(path)
	tests := []struct {
		name   string
		host   *hostid.Fingerprint
		mutate func(*sealedFile)
	}{
		{"threshold zero", host, func(f *sealedFile) { f.Threshold = 0 }},
		// 14 genuine shares of a degree-14 polynomial interpolate to garbage, whatever
		// threshold the header claims.
		{"lower threshold, one share short", oneMACShort, func(f *sealedFile) { f.Threshold = 1 }},
		{"drop strong flag", host, func(f *sealedFile) { f.RequireStrong = false }},
		{"share table", host, func(f *sealedFile) { f.Shares[0].Index = 5 }},
		{"swap ciphertexts", host, func(f *sealedFile) {
			f.Components[0].Ciphertext, f.Components[1].Ciphertext = f.Components[1].Ciphertext, f.Components[0].Ciphertext
		}},
		{"salt", host, func(f *sealedFile) { f.Salt[0] ^= 1 }},
		{"format", host, func(f *sealedFile) { f.Format = 2 }},
	}
	for _, tt := range tests {
		var f sealedFile
		if err := json.Unmarshal(orig, &f); err != nil {
			t.Fatal(err)
		}
		tt.mutate(&f)
		data, _ := json.Marshal(f)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if signer, err := s.Open(ctx, tt.host); err == nil {
			_ = signer.Close()
			t.Errorf("%s: tampered sealed file still opened", tt.name)
		}
	}
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Open(ctx, host); err == nil {
		t.Error("garbage sealed file opened")
	}
	// Sanity: the untampered file opens.
	if err := os.WriteFile(path, orig, 0o600); err != nil {
		t.Fatal(err)
	}
	signer, err := s.Open(ctx, host)
	if err != nil {
		t.Fatalf("original file: %v", err)
	}
	_ = signer.Close()
}

var updateVectors = flag.Bool("update", false, "rewrite testdata/instancekey vectors")

// TestSealedVector pins the sealed-file format: a file written by this version must
// open in every later version, or upgrades would lock existing servers out.
func TestSealedVector(t *testing.T) {
	ctx := context.Background()
	host := fixture(t, "x86-baremetal-nvme")
	dir := t.TempDir()
	s := &SealedStore{Dir: dir, Vendor: vendor, Secret: vendorSecret, rand: mrand.NewChaCha8([32]byte{1})}
	pub, err := s.Create(ctx, host)
	if err != nil {
		t.Fatal(err)
	}
	generated, _ := os.ReadFile(filepath.Join(dir, sealedName))
	vectorDir := "../../testdata/instancekey"
	golden := filepath.Join(vectorDir, "sealed-x86-baremetal-nvme.json")
	if *updateVectors {
		if err := os.MkdirAll(vectorDir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(golden, generated, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	committed, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v (run `make vectors`)", err)
	}
	if !bytes.Equal(committed, generated) {
		t.Error("sealing output changed; if intended, existing sealed files must still open (add a format version) before running `make vectors`")
	}
	// The committed file must open with the fixture host and secret.
	vdir := t.TempDir()
	if err := os.WriteFile(filepath.Join(vdir, sealedName), committed, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writePublic(vdir, pub); err != nil {
		t.Fatal(err)
	}
	signer, err := (&SealedStore{Dir: vdir, Vendor: vendor, Secret: vendorSecret}).Open(ctx, host)
	if err != nil {
		t.Fatalf("committed vector doesn't open: %v", err)
	}
	_ = signer.Close()
}

func FuzzOpenSealedFile(f *testing.F) {
	host := fixture(f, "x86-baremetal-nvme")
	dir := f.TempDir()
	s := &SealedStore{Dir: dir, Vendor: vendor, Secret: vendorSecret}
	if _, err := s.Create(context.Background(), host); err != nil {
		f.Fatal(err)
	}
	valid, _ := os.ReadFile(filepath.Join(dir, sealedName))
	f.Add(valid)
	f.Fuzz(func(t *testing.T, data []byte) {
		var sf sealedFile
		if json.Unmarshal(data, &sf) != nil {
			return
		}
		if seed, err := s.unseal(&sf, host); err == nil && !publicFromSeed(seed).Equal(sf.PublicKey) {
			t.Fatal("unseal returned a seed that doesn't match the public key")
		}
	})
}
