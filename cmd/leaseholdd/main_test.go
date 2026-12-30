// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mimirsoft/leasehold/internal/server/config"
)

func TestLoadConfig(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "leaseholdd.yaml")
	if err := os.WriteFile(file, []byte("vendor: acme\ndata_dir: /srv/lh\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := loadConfig(file, "", config.BuildDefaults{})
	if err != nil || cfg.DataDir != "/srv/lh" {
		t.Fatalf("explicit config: %+v, %v", cfg, err)
	}
	if _, err := loadConfig(file, "globex", config.BuildDefaults{}); err == nil {
		t.Error("--vendor mismatch with config accepted")
	}
	if _, err := loadConfig(filepath.Join(dir, "missing.yaml"), "", config.BuildDefaults{}); err == nil {
		t.Error("missing explicit config accepted")
	}
	if _, err := loadConfig("", "", config.BuildDefaults{}); err == nil {
		t.Error("reference build without --vendor or --config accepted")
	}
	// No default file for this vendor on the test machine: defaults apply.
	cfg, err = loadConfig("", "test-vendor-xyz", config.BuildDefaults{})
	if err != nil || cfg.Vendor != "test-vendor-xyz" || cfg.DataDir != "/var/lib/leasehold/test-vendor-xyz" {
		t.Errorf("defaults: %+v, %v", cfg, err)
	}
	cfg, err = loadConfig("", "", config.BuildDefaults{Vendor: "test-vendor-xyz", Port: 27400})
	if err != nil || cfg.Listen != ":27400" {
		t.Errorf("vendor build defaults: %+v, %v", cfg, err)
	}
}
