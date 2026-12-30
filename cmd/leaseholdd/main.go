// SPDX-License-Identifier: Apache-2.0

// Command leaseholdd is the Leasehold license server. It serves one vendor (ADR-0008)
// and is normally run by systemd as leaseholdd@<vendor>.service.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/mimirsoft/leasehold/internal/secmem"
	"github.com/mimirsoft/leasehold/internal/server"
	"github.com/mimirsoft/leasehold/internal/server/config"
	"github.com/mimirsoft/leasehold/internal/version"
)

// Set by vendor builds with -ldflags -X (ADR-0008). The reference build leaves them
// empty, and the vendor comes from the configuration or --vendor.
var (
	buildVendor string
	buildPort   string
	// buildVendorKeys is a comma-separated list of "lhpub1:..." keys. When set, they're
	// the only keys licenses may be signed with, and runtime pinning is disabled.
	buildVendorKeys string
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "leaseholdd:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	fl := flag.NewFlagSet("leaseholdd", flag.ContinueOnError)
	fl.SetOutput(stderr)
	configPath := fl.String("config", "", "configuration file (default /etc/leasehold/<vendor>/leaseholdd.yaml)")
	vendor := fl.String("vendor", "", "vendor to serve (reference build only; vendor builds have it built in)")
	showVersion := fl.Bool("version", false, "print the version and exit")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if fl.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", fl.Args())
	}
	if *showVersion {
		fmt.Fprintln(stdout, version.String("leaseholdd"))
		return nil
	}

	build := config.BuildDefaults{Vendor: buildVendor}
	if buildPort != "" {
		p, err := strconv.Atoi(buildPort)
		if err != nil {
			return fmt.Errorf("bad build port %q", buildPort)
		}
		build.Port = p
	}
	cfg, err := loadConfig(*configPath, *vendor, build)
	if err != nil {
		return err
	}
	level, _ := cfg.SlogLevel()
	logger := slog.New(slog.NewJSONHandler(stdout, &slog.HandlerOptions{Level: level}))
	// Before any key is loaded: no core dumps, no ptrace by non-root (instance-key.md §5.4).
	if err := secmem.HardenProcess(); err != nil {
		logger.Warn("could not harden the process; key material may appear in core dumps", "err", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var vendorKeys []string
	for _, k := range strings.Split(buildVendorKeys, ",") {
		if k = strings.TrimSpace(k); k != "" {
			vendorKeys = append(vendorKeys, k)
		}
	}
	d, err := server.New(ctx, server.Options{Config: cfg, Logger: logger, Version: version.Version, VendorKeys: vendorKeys})
	if err != nil {
		return err
	}
	return d.Run(ctx)
}

// loadConfig reads the explicit config file, or the vendor's default file if it exists,
// or falls back to defaults.
func loadConfig(path, vendor string, build config.BuildDefaults) (*config.Config, error) {
	explicit := path != ""
	if !explicit {
		v := build.Vendor
		if v == "" {
			v = vendor
		}
		if v == "" {
			return nil, errors.New("--vendor or --config is required (this is the reference build)")
		}
		path = config.Path(v)
	}
	f, err := os.Open(path) //nolint:gosec // operator-supplied config path
	if errors.Is(err, fs.ErrNotExist) && !explicit {
		if build.Vendor == "" {
			build.Vendor = vendor
		}
		return config.Default(build)
	}
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // read-only
	cfg, err := config.Parse(f, build)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if vendor != "" && cfg.Vendor != vendor {
		return nil, fmt.Errorf("--vendor %q does not match %s (vendor %q)", vendor, path, cfg.Vendor)
	}
	return cfg, nil
}
