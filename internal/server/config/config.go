// SPDX-License-Identifier: Apache-2.0

// Package config loads leaseholdd's configuration file,
// /etc/leasehold/<vendor>/leaseholdd.yaml (Phase 1 design §10.1).
package config

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// DefaultPort is the client API port of the reference build (decision D9). Vendor
// builds set their own.
const DefaultPort = 7470

// Config is the daemon configuration. Zero values are replaced by defaults.
type Config struct {
	// Vendor is the one vendor this daemon serves (ADR-0008). Vendor builds bake it in,
	// and a configured value must then match.
	Vendor string `yaml:"vendor"`
	// Listen is the client API address (TLS 1.3 only), "host:port". Default ":<port>".
	Listen string `yaml:"listen"`
	// DataDir holds the database and sealed instance key.
	DataDir string `yaml:"data_dir"`
	// AdminSocket is the unix socket lhctl uses.
	AdminSocket string `yaml:"admin_socket"`
	// AdminGroup owns the admin socket; members may run lhctl. Empty keeps the
	// daemon's own group.
	AdminGroup string `yaml:"admin_group"`
	// MetricsListen enables the Prometheus endpoint (off when empty).
	MetricsListen string `yaml:"metrics_listen"`
	// LogLevel is debug, info, warn, or error.
	LogLevel string `yaml:"log_level"`
	// LeaseTTL and HeartbeatInterval control leases (design §5.4).
	LeaseTTL          time.Duration `yaml:"lease_ttl"`
	HeartbeatInterval time.Duration `yaml:"heartbeat_interval"`
}

// BuildDefaults are compiled into a binary. The reference build leaves Vendor empty;
// vendor builds set Vendor and Port (ADR-0008).
type BuildDefaults struct {
	Vendor string
	Port   int
}

var vendorRe = regexp.MustCompile(`^[a-z0-9-]{2,64}$`)

// Parse reads a configuration file. Unknown keys are errors, so a misspelled setting
// can't be silently ignored.
func Parse(r io.Reader, build BuildDefaults) (*Config, error) {
	var c Config
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("config: %w", err)
	}
	if err := c.complete(build); err != nil {
		return nil, err
	}
	return &c, nil
}

// Default returns the configuration used when no file exists.
func Default(build BuildDefaults) (*Config, error) {
	var c Config
	if err := c.complete(build); err != nil {
		return nil, err
	}
	return &c, nil
}

// Path returns the conventional configuration path for a vendor.
func Path(vendor string) string {
	return filepath.Join("/etc/leasehold", vendor, "leaseholdd.yaml")
}

func (c *Config) complete(build BuildDefaults) error {
	switch {
	case build.Vendor != "" && c.Vendor == "":
		c.Vendor = build.Vendor
	case build.Vendor != "" && c.Vendor != build.Vendor:
		return fmt.Errorf("config: vendor %q, but this leaseholdd is built for %q", c.Vendor, build.Vendor)
	case c.Vendor == "":
		return errors.New("config: vendor is required (this is the reference build)")
	}
	if !vendorRe.MatchString(c.Vendor) {
		return fmt.Errorf("config: invalid vendor id %q", c.Vendor)
	}
	port := build.Port
	if port == 0 {
		port = DefaultPort
	}
	setDefault(&c.Listen, fmt.Sprintf(":%d", port))
	setDefault(&c.DataDir, filepath.Join("/var/lib/leasehold", c.Vendor))
	setDefault(&c.AdminSocket, filepath.Join("/run/leasehold", c.Vendor, "admin.sock"))
	setDefault(&c.LogLevel, "info")
	if c.LeaseTTL == 0 {
		c.LeaseTTL = 5 * time.Minute
	}
	if c.HeartbeatInterval == 0 {
		c.HeartbeatInterval = time.Minute
	}
	return c.validate()
}

func setDefault(s *string, def string) {
	if *s == "" {
		*s = def
	}
}

func (c *Config) validate() error {
	var problems []string
	add := func(ok bool, msg string) {
		if !ok {
			problems = append(problems, msg)
		}
	}
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		add(false, "listen: "+err.Error())
	}
	if c.MetricsListen != "" {
		if _, _, err := net.SplitHostPort(c.MetricsListen); err != nil {
			add(false, "metrics_listen: "+err.Error())
		}
	}
	add(filepath.IsAbs(c.DataDir), "data_dir must be an absolute path")
	add(filepath.IsAbs(c.AdminSocket), "admin_socket must be an absolute path")
	add(len(c.AdminSocket) < 104, "admin_socket path too long for a unix socket")
	_, err := c.SlogLevel()
	add(err == nil, "log_level must be debug, info, warn, or error")
	add(c.LeaseTTL >= 30*time.Second && c.LeaseTTL <= 24*time.Hour, "lease_ttl must be between 30s and 24h")
	add(c.HeartbeatInterval >= time.Second, "heartbeat_interval must be at least 1s")
	add(c.HeartbeatInterval*2 <= c.LeaseTTL, "heartbeat_interval must be at most half of lease_ttl, so one missed heartbeat doesn't lose the lease")
	if len(problems) > 0 {
		return fmt.Errorf("config: %s", strings.Join(problems, "; "))
	}
	return nil
}

// SlogLevel returns LogLevel as a slog.Level.
func (c *Config) SlogLevel() (slog.Level, error) {
	var l slog.Level
	err := l.UnmarshalText([]byte(c.LogLevel))
	return l, err
}
