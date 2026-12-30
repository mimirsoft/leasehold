// SPDX-License-Identifier: Apache-2.0

// Package server is leaseholdd: it owns the data directory, the database, and the
// listeners. Phase 1 tasks add activation, the lease engine, and the client API on top
// of this skeleton (docs/design/phase1-server.md).
package server

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"

	"github.com/mimirsoft/leasehold/gen/leasehold/admin/v1alpha/adminv1alphaconnect"
	"github.com/mimirsoft/leasehold/gen/leasehold/v1alpha/leaseholdv1alphaconnect"
	"github.com/mimirsoft/leasehold/internal/server/clockguard"
	"github.com/mimirsoft/leasehold/internal/server/config"
	"github.com/mimirsoft/leasehold/internal/server/leases"
	"github.com/mimirsoft/leasehold/internal/server/store"
	"github.com/mimirsoft/leasehold/pkg/hostid"
	"github.com/mimirsoft/leasehold/pkg/instancekey"
	"github.com/mimirsoft/leasehold/pkg/license"
)

// Options configure a Daemon.
type Options struct {
	Config  *config.Config
	Logger  *slog.Logger
	Version string
	// Now is the system clock; nil uses time.Now. The daemon decides by the clock
	// guard's verified time, which is built on it (design §9).
	Now func() time.Time
	// ClockElapsed is the guard's monotonic clock. Nil uses the real one, except with an
	// injected Now, where no monotonic time passes (tests move Now instead).
	ClockElapsed func() time.Duration
	// ClockTolerance overrides clockguard.DefaultTolerance (tests).
	ClockTolerance time.Duration
	// ClockEvidence are the files whose modification times bound the clock. Nil uses
	// clockguard.DefaultEvidence with the real clock, and none with an injected Now.
	ClockEvidence []string
	// Host is where the host fingerprint is read; nil uses the real system.
	Host *hostid.Source
	// KeyStore holds the instance key; nil uses a SealedStore in the data dir.
	KeyStore instancekey.KeyStore
	// SealSecret is the sealing secret compiled into vendor builds (ADR-0007, per
	// customer). Nil uses the reference build's public secret.
	SealSecret []byte
	// VendorKeys are compiled into vendor builds ("lhpub1:..."). When empty this is the
	// reference build, which pins vendor keys on first install instead.
	VendorKeys []string
	// SessionLifetime and SessionRotateAfter override the session timing (tests).
	SessionLifetime, SessionRotateAfter time.Duration
	// BeaconInterval overrides DefaultBeaconInterval (tests).
	BeaconInterval time.Duration
}

// Daemon is a running leaseholdd.
type Daemon struct {
	cfg     *config.Config
	log     *slog.Logger
	version string
	now     func() time.Time
	started time.Time
	lock    *os.File
	store   *store.Store

	host       hostid.Source
	keys       instancekey.KeyStore
	vendorKeys []ed25519.PublicKey // baked in; nil for the reference build

	keyMu       sync.RWMutex // guards instanceKey and keyProblem
	instanceKey license.PublicKey
	keyProblem  string     // why there's no instance key, if there isn't
	ensureMu    sync.Mutex // serializes instance key creation
	resealMu    sync.Mutex // serializes reseals

	bootNonce                           string
	sessionLifetime, sessionRotateAfter time.Duration
	rotateNow                           chan struct{}
	warnUnlockedOnce                    sync.Once
	sessMu                              sync.RWMutex // guards the fields below
	current, previous                   *activeSession
	sessionProblem                      string

	engine     *leases.Engine
	entMu      sync.RWMutex // guards ents and entProblem
	ents       []leases.Entitlement
	entProblem string
	listenAddr atomic.Pointer[string] // client API address once listening

	violMu         sync.RWMutex // guards violations
	violations     []store.Violation
	beaconInterval time.Duration
	beaconState    atomic.Pointer[string]

	clock         *clockguard.Guard
	clockMu       sync.RWMutex // guards clockStatus and lastClockMark
	clockStatus   clockguard.Status
	lastClockMark time.Time
}

// New prepares the data directory: it takes the exclusive lock, then opens and
// migrates the database. Nothing listens until Run.
func New(ctx context.Context, opts Options) (*Daemon, error) {
	cfg := opts.Config
	d := &Daemon{cfg: cfg, log: opts.Logger, version: opts.Version, now: opts.Now}
	if d.log == nil {
		d.log = slog.New(slog.DiscardHandler)
	}
	if d.now == nil {
		d.now = time.Now
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	if fi, err := os.Stat(cfg.DataDir); err == nil && fi.Mode().Perm()&0o077 != 0 {
		d.log.Warn("data directory is accessible to other users; it should be mode 0700", "dir", cfg.DataDir, "mode", fi.Mode().Perm().String())
	}
	lock, err := lockFile(filepath.Join(cfg.DataDir, "leaseholdd.lock"))
	if err != nil {
		return nil, err
	}
	d.lock = lock
	st, err := store.Open(ctx, filepath.Join(cfg.DataDir, "leasehold.db"))
	if err != nil {
		_ = lock.Close()
		return nil, err
	}
	d.store = st
	if err := d.newClockGuard(ctx, opts); err != nil {
		_ = d.close()
		return nil, err
	}
	d.started = d.now()

	d.bootNonce = newBootNonce()
	d.rotateNow = make(chan struct{}, 1)
	d.sessionLifetime, d.sessionRotateAfter = DefaultSessionLifetime, DefaultSessionRotateAfter
	if opts.SessionLifetime > 0 {
		d.sessionLifetime = opts.SessionLifetime
	}
	if opts.SessionRotateAfter > 0 {
		d.sessionRotateAfter = opts.SessionRotateAfter
	}
	if d.sessionRotateAfter >= d.sessionLifetime {
		_ = d.close()
		return nil, errors.New("session rotation interval must be shorter than the session lifetime")
	}

	d.host = hostid.System()
	if opts.Host != nil {
		d.host = *opts.Host
	}
	for _, s := range opts.VendorKeys {
		k, err := license.ParsePublicKey(s)
		if err != nil {
			_ = d.close()
			return nil, fmt.Errorf("built-in vendor key: %w", err)
		}
		d.vendorKeys = append(d.vendorKeys, k)
	}
	if d.engine, err = leases.New(ctx, st, leases.Config{TTL: cfg.LeaseTTL, Heartbeat: cfg.HeartbeatInterval}); err != nil {
		_ = d.close()
		return nil, err
	}
	d.keys = opts.KeyStore
	if d.keys == nil {
		d.keys = &instancekey.SealedStore{Dir: cfg.DataDir, Vendor: cfg.Vendor, Secret: opts.SealSecret}
	}
	if err := d.ensureInstanceKey(ctx); err != nil {
		_ = d.close()
		return nil, err
	}
	if err := d.startChain(ctx); err != nil {
		_ = d.close()
		return nil, fmt.Errorf("starting the event chain: %w", err)
	}
	if err := d.loadViolations(ctx); err != nil {
		_ = d.close()
		return nil, err
	}
	d.beaconInterval = DefaultBeaconInterval
	if opts.BeaconInterval > 0 {
		d.beaconInterval = opts.BeaconInterval
	}
	return d, nil
}

// Run serves until ctx is canceled, then shuts down gracefully and releases the data
// directory. A Daemon can't be restarted after Run returns.
func (d *Daemon) Run(ctx context.Context) (err error) {
	defer func() {
		if cerr := d.close(); err == nil {
			err = cerr
		}
	}()

	adminLn, err := d.listenAdmin()
	if err != nil {
		return err
	}
	srv := connect.NewServer()
	adminv1alphaconnect.RegisterAdminServiceHandler(srv, &adminService{d: d})
	mux := http.NewServeMux()
	connecthttp.Mount(mux, srv)
	admin := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}

	clientLn, err := net.Listen("tcp", d.cfg.Listen)
	if err != nil {
		_ = adminLn.Close()
		return fmt.Errorf("client API: %w", err)
	}
	addr := clientLn.Addr().String()
	d.listenAddr.Store(&addr)
	csrv := connect.NewServer()
	leaseholdv1alphaconnect.RegisterLeaseServiceHandler(csrv, &leaseService{d: d})
	cmux := http.NewServeMux()
	// Requests are small; the largest is a Checkout carrying a token and certificate as
	// evidence (§8.2), each bounded by sigdoc.MaxPayload.
	connecthttp.Mount(cmux, csrv, connecthttp.WithReadMaxBytes(clientMaxRequest))
	client := &http.Server{Handler: cmux, TLSConfig: d.tlsConfig(),
		ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 5 * time.Minute,
		ErrorLog: slog.NewLogLogger(d.log.Handler(), slog.LevelDebug)} // failed handshakes are routine

	// The lease engine needs the licenses before the first request.
	if _, _, err := d.evaluateLicenses(ctx); err != nil {
		d.log.Error("evaluating licenses", "err", err)
	}

	bgCtx, stopBackground := context.WithCancel(ctx)
	var bg sync.WaitGroup
	bg.Go(func() { d.sessionLoop(bgCtx) })
	bg.Go(func() { d.maintenanceLoop(bgCtx) })
	d.startBeacon(bgCtx, &bg)
	defer func() { stopBackground(); bg.Wait() }()

	errc := make(chan error, 2)
	go func() { errc <- fmt.Errorf("admin server: %w", admin.Serve(adminLn)) }()
	go func() { errc <- fmt.Errorf("client API: %w", client.ServeTLS(clientLn, "", "")) }()
	d.log.Info("leaseholdd started", "version", d.version, "vendor", d.cfg.Vendor,
		"data_dir", d.cfg.DataDir, "admin_socket", d.cfg.AdminSocket, "listen", addr)

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errc:
	}
	d.log.Info("leaseholdd stopping")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	errs := []error{runErr, client.Shutdown(shutdownCtx), admin.Shutdown(shutdownCtx)}
	for range cap(errc) - btoi(runErr != nil) {
		if err := <-errc; !errors.Is(err, http.ErrServerClosed) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Close releases resources of a Daemon whose Run was never called.
func (d *Daemon) Close() error { return d.close() }

func (d *Daemon) close() error {
	d.wipeSessions()
	var errs []error
	if d.store != nil && d.clock != nil {
		d.persistClock(context.Background(), d.clock.Now())
	}
	if d.store != nil {
		errs = append(errs, d.store.Close())
		d.store = nil
	}
	if d.lock != nil {
		errs = append(errs, d.lock.Close())
		d.lock = nil
	}
	return errors.Join(errs...)
}

// listenAdmin creates the admin socket: mode 0660, owned by the admin group if one is
// configured. Holding the data-directory lock means any existing socket file is stale.
func (d *Daemon) listenAdmin() (net.Listener, error) {
	path := d.cfg.AdminSocket
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("admin socket path %s exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if ul, ok := ln.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(true)
	}
	if err := os.Chmod(path, 0o660); err != nil { //nolint:gosec // group leasehold-admin must reach the socket
		_ = ln.Close()
		return nil, err
	}
	if g := d.cfg.AdminGroup; g != "" {
		grp, err := user.LookupGroup(g)
		if err != nil {
			_ = ln.Close()
			return nil, fmt.Errorf("admin_group: %w", err)
		}
		gid, _ := strconv.Atoi(grp.Gid)
		if err := os.Chown(path, -1, gid); err != nil {
			_ = ln.Close()
			return nil, fmt.Errorf("admin_group %s: %w", g, err)
		}
	}
	return ln, nil
}
