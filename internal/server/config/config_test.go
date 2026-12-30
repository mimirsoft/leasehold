// SPDX-License-Identifier: Apache-2.0

package config

import (
	"strings"
	"testing"
	"time"
)

func TestDefaults(t *testing.T) {
	c, err := Parse(strings.NewReader("vendor: acme\n"), BuildDefaults{})
	if err != nil {
		t.Fatal(err)
	}
	want := Config{
		Vendor: "acme", Listen: ":7470", DataDir: "/var/lib/leasehold/acme",
		AdminSocket: "/run/leasehold/acme/admin.sock", LogLevel: "info",
		LeaseTTL: 5 * time.Minute, HeartbeatInterval: time.Minute, Beacon: "239.255.76.72:7470",
	}
	if *c != want {
		t.Errorf("defaults:\n got %+v\nwant %+v", *c, want)
	}
	if Path("acme") != "/etc/leasehold/acme/leaseholdd.yaml" {
		t.Errorf("Path = %s", Path("acme"))
	}
}

func TestVendorBuild(t *testing.T) {
	build := BuildDefaults{Vendor: "acme", Port: 27400}
	c, err := Default(build)
	if err != nil {
		t.Fatal(err)
	}
	if c.Vendor != "acme" || c.Listen != ":27400" || c.Beacon != "239.255.76.72:27400" {
		t.Errorf("vendor build defaults = %+v", c)
	}
	if _, err := Parse(strings.NewReader("vendor: globex\n"), build); err == nil {
		t.Error("vendor build accepted a different configured vendor")
	}
	if _, err := Default(BuildDefaults{}); err == nil {
		t.Error("reference build without a vendor accepted")
	}
}

func TestOverridesAndEmptyFile(t *testing.T) {
	c, err := Parse(strings.NewReader(`
vendor: acme
listen: 10.0.0.5:9000
data_dir: /srv/leasehold
lease_ttl: 10m
heartbeat_interval: 2m
log_level: debug
beacon: "off"
`), BuildDefaults{})
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != "10.0.0.5:9000" || c.DataDir != "/srv/leasehold" || c.LeaseTTL != 10*time.Minute || c.Beacon != BeaconOff {
		t.Errorf("overrides not applied: %+v", c)
	}
	if _, err := Parse(strings.NewReader(""), BuildDefaults{Vendor: "acme"}); err != nil {
		t.Errorf("empty file with vendor build: %v", err)
	}
}

func TestRejects(t *testing.T) {
	for name, yaml := range map[string]string{
		"unknown key":        "vendor: acme\nlisten_addr: :1\n",
		"bad vendor":         "vendor: Acme Corp\n",
		"bad listen":         "vendor: acme\nlisten: 7470\n",
		"relative data dir":  "vendor: acme\ndata_dir: data\n",
		"bad log level":      "vendor: acme\nlog_level: loud\n",
		"ttl too short":      "vendor: acme\nlease_ttl: 5s\n",
		"heartbeat too slow": "vendor: acme\nlease_ttl: 1m\nheartbeat_interval: 45s\n",
		"bad metrics listen": "vendor: acme\nmetrics_listen: nope\n",
		"not yaml":           "vendor: [\n",
		"unicast beacon":     "vendor: acme\nbeacon: 10.0.0.5:7470\n",
		"beacon no port":     "vendor: acme\nbeacon: 239.255.1.1\n",
		"ipv6 beacon":        "vendor: acme\nbeacon: \"[ff05::1]:7470\"\n",
	} {
		if _, err := Parse(strings.NewReader(yaml), BuildDefaults{}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
