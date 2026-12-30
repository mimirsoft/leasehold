// SPDX-License-Identifier: Apache-2.0

package client

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"strconv"
	"strings"
)

// DefaultPort is leaseholdd's client API port unless the vendor build changes it.
const DefaultPort = 7470

// Hooks for tests.
var (
	clientConfPath = func(vendor string) string { return "/etc/leasehold/" + vendor + "/client.conf" }
	lookupSRV      = func(ctx context.Context, name string) ([]*net.SRV, error) {
		_, srvs, err := net.DefaultResolver.LookupSRV(ctx, "", "", name)
		return srvs, err
	}
)

// envName is the per-vendor environment variable, e.g. LEASEHOLD_ACME_SERVER.
func envName(vendor string) string {
	b := []byte(strings.ToUpper(vendor))
	for i, c := range b {
		if (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			b[i] = '_'
		}
	}
	return "LEASEHOLD_" + string(b) + "_SERVER"
}

// discover returns the servers to try, in order, and where they came from (design §7).
// The first source that names any server wins. Wherever the list comes from, a server
// is trusted only once it proves itself (Dial), so a spoofed DNS answer or environment
// gets nothing but a GetServerInfo request.
func discover(ctx context.Context, cfg Config) (servers []string, source string, err error) {
	port := cfg.DefaultPort
	if port == 0 {
		port = DefaultPort
	}
	norm := func(src string, list []string) ([]string, string, error) {
		var out []string
		for _, s := range list {
			if s = strings.TrimSpace(s); s == "" {
				continue
			}
			addr, err := normalizeAddr(s, port)
			if err != nil {
				return nil, src, fmt.Errorf("leasehold: server %q from %s: %w", s, src, err)
			}
			out = append(out, addr)
		}
		return out, src, nil
	}

	if len(cfg.Servers) > 0 {
		return norm("Config.Servers", cfg.Servers)
	}
	for _, name := range []string{envName(cfg.Vendor), "LEASEHOLD_SERVER"} {
		if v := os.Getenv(name); strings.TrimSpace(v) != "" {
			return norm("$"+name, strings.Split(v, ","))
		}
	}
	path := clientConfPath(cfg.Vendor)
	switch list, err := readClientConf(path); {
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return nil, path, fmt.Errorf("leasehold: %w", err)
	case len(list) > 0:
		return norm(path, list)
	}
	name := "_leasehold-" + cfg.Vendor + "._tcp"
	srvs, err := lookupSRV(ctx, name)
	if err != nil {
		return nil, "DNS SRV " + name, nil // no record is the normal case without DNS setup
	}
	var list []string
	for _, s := range srvs { // ordered by priority and weight
		if target := strings.TrimSuffix(s.Target, "."); target != "" {
			list = append(list, net.JoinHostPort(target, strconv.Itoa(int(s.Port))))
		}
	}
	return norm("DNS SRV "+name, list)
}

// normalizeAddr adds the default port to a bare host and checks the result.
func normalizeAddr(s string, port int) (string, error) {
	host, p, err := net.SplitHostPort(s)
	if err != nil {
		// A bare host, or a bare IPv6 address.
		host, p = strings.Trim(s, "[]"), strconv.Itoa(port)
	}
	if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("bad port %q", p)
	}
	if host == "" || strings.ContainsAny(host, " /") {
		return "", fmt.Errorf("bad host %q", host)
	}
	return net.JoinHostPort(host, p), nil
}

// readClientConf reads "server host[:port]" lines. Blank lines and lines starting with
// "#" are ignored, and so are other keys, which later versions may add.
func readClientConf(path string) ([]string, error) {
	f, err := os.Open(path) //nolint:gosec // a fixed, per-vendor path
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // read-only
	var out []string
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, _ := strings.Cut(line, " ")
		if key != "server" {
			continue
		}
		if val = strings.TrimSpace(val); val == "" {
			return nil, fmt.Errorf("%s:%d: server needs an address", path, n)
		}
		out = append(out, val)
	}
	return out, sc.Err()
}
