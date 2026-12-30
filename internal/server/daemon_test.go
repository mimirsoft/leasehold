// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	adminv1 "github.com/mimirsoft/leasehold/gen/leasehold/admin/v1alpha"
	"github.com/mimirsoft/leasehold/internal/server/adminclient"
	"github.com/mimirsoft/leasehold/internal/server/config"
	"github.com/mimirsoft/leasehold/internal/server/store"
)

func testConfig(t *testing.T) *config.Config {
	t.Helper()
	dir := t.TempDir()
	c, err := config.Default(config.BuildDefaults{Vendor: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	c.DataDir = filepath.Join(dir, "data")
	c.AdminSocket = filepath.Join(dir, "run", "admin.sock")
	c.Listen = "127.0.0.1:0"
	c.Beacon = config.BeaconOff // tests that use the beacon pick their own group and port
	return c
}

// start runs a daemon until the test ends and waits for its admin socket.
func start(t *testing.T, cfg *config.Config) {
	t.Helper()
	startWith(t, Options{Config: cfg, Version: "test"})
}

// startWith is start with full options; it returns a function that stops the daemon
// early (it also stops at the end of the test).
func startWith(t *testing.T, opts Options) (stop func()) {
	t.Helper()
	cfg := opts.Config
	d, err := New(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			if err := <-done; err != nil {
				t.Errorf("Run: %v", err)
			}
		})
	}
	t.Cleanup(stop)
	waitForSocket(t, cfg.AdminSocket)
	return stop
}

func waitForSocket(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := adminclient.New(path).Status(context.Background(), &adminv1.StatusRequest{}); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("admin socket %s never answered", path)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestStatus(t *testing.T) {
	cfg := testConfig(t)
	start(t, cfg)
	st, err := adminclient.New(cfg.AdminSocket).Status(context.Background(), &adminv1.StatusRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if st.GetVendor() != "acme" || st.GetVersion() != "test" || st.GetSchemaVersion() != int64(store.LatestVersion()) || st.GetDataDir() != cfg.DataDir {
		t.Errorf("Status = %v", st)
	}
	if fi, err := os.Stat(cfg.AdminSocket); err != nil || fi.Mode().Perm() != 0o660 {
		t.Errorf("socket mode = %v, %v; want 0660", fi.Mode().Perm(), err)
	}
	if fi, err := os.Stat(cfg.DataDir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("data dir mode = %v, %v; want 0700", fi.Mode().Perm(), err)
	}
}

func TestSecondDaemonRefused(t *testing.T) {
	cfg := testConfig(t)
	start(t, cfg)
	second := *cfg
	second.AdminSocket = filepath.Join(t.TempDir(), "other.sock")
	if _, err := New(context.Background(), Options{Config: &second}); !errors.Is(err, ErrLocked) {
		t.Errorf("second daemon on the same data dir: %v, want ErrLocked", err)
	}
}

func TestRestartAndStaleSocket(t *testing.T) {
	cfg := testConfig(t)
	d, err := New(context.Background(), Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	waitForSocket(t, cfg.AdminSocket)
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run: %v", err)
	}
	if _, err := os.Stat(cfg.AdminSocket); !os.IsNotExist(err) {
		t.Errorf("socket not removed on shutdown: %v", err)
	}

	// A crash leaves the socket file behind; the next start must replace it.
	ln, err := net.Listen("unix", cfg.AdminSocket)
	if err != nil {
		t.Fatal(err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = ln.Close()
	if fi, err := os.Lstat(cfg.AdminSocket); err != nil || fi.Mode()&os.ModeSocket == 0 {
		t.Fatalf("test setup: no stale socket: %v", err)
	}
	start(t, cfg) // lock was released, so a restart works and replaces the socket
}

func TestRefusesNonSocketPath(t *testing.T) {
	cfg := testConfig(t)
	if err := os.MkdirAll(filepath.Dir(cfg.AdminSocket), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.AdminSocket, []byte("important"), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := New(context.Background(), Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Run(context.Background()); err == nil {
		t.Error("Run replaced a regular file at the socket path")
	}
	if data, _ := os.ReadFile(cfg.AdminSocket); string(data) != "important" {
		t.Error("regular file at the socket path was modified")
	}
}
