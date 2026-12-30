// SPDX-License-Identifier: Apache-2.0

package instancekey

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/mimirsoft/leasehold/pkg/license"
)

func TestPlainFileStore(t *testing.T) {
	ctx := context.Background()
	s := &PlainFileStore{Dir: t.TempDir()}
	if _, err := s.Public(ctx); !errors.Is(err, ErrNoKey) {
		t.Fatalf("Public before Create = %v, want ErrNoKey", err)
	}
	pub, err := s.Create(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create(ctx, nil); !errors.Is(err, ErrExists) {
		t.Errorf("second Create = %v, want ErrExists", err)
	}
	got, err := s.Public(ctx)
	if err != nil || !got.Equal(pub) {
		t.Fatalf("Public = %v, %v", got, err)
	}

	signer, err := s.Open(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	alg, sig, err := license.SignWith(signer, []byte("msg"))
	if err != nil || alg != license.AlgEd25519 {
		t.Fatalf("SignWith = %s, %v", alg, err)
	}
	if err := pub.Verify([]byte("msg"), sig); err != nil {
		t.Errorf("signature doesn't verify with the instance public key: %v", err)
	}
	if err := signer.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := license.SignWith(signer, []byte("msg")); err == nil {
		t.Error("signer still works after Close")
	}

	if fi, _ := os.Stat(filepath.Join(s.Dir, plainFile)); fi.Mode().Perm() != 0o600 {
		t.Errorf("key file mode %v", fi.Mode().Perm())
	}
}

func TestPlainFileStoreDetectsMismatch(t *testing.T) {
	ctx := context.Background()
	a, b := &PlainFileStore{Dir: t.TempDir()}, &PlainFileStore{Dir: t.TempDir()}
	for _, s := range []*PlainFileStore{a, b} {
		if _, err := s.Create(ctx, nil); err != nil {
			t.Fatal(err)
		}
	}
	other, _ := os.ReadFile(filepath.Join(b.Dir, plainFile))
	if err := os.WriteFile(filepath.Join(a.Dir, plainFile), other, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Open(ctx, nil); err == nil {
		t.Error("Open accepted a key file that doesn't match instance.pub")
	}
}
