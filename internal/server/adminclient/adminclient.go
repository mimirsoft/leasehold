// SPDX-License-Identifier: Apache-2.0

// Package adminclient connects to leaseholdd's admin unix socket.
package adminclient

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"

	"github.com/mimirsoft/leasehold/gen/leasehold/admin/v1alpha/adminv1alphaconnect"
)

// RunDir is where leaseholdd daemons put their admin sockets, one directory per vendor.
const RunDir = "/run/leasehold"

// SocketPath returns the admin socket of a vendor's daemon.
func SocketPath(vendor string) string { return filepath.Join(RunDir, vendor, "admin.sock") }

// Find returns the socket to use: the given path, the vendor's socket, or the only
// daemon's socket when exactly one is running (ADR-0008: one daemon per vendor).
func Find(socket, vendor string) (string, error) {
	switch {
	case socket != "":
		return socket, nil
	case vendor != "":
		return SocketPath(vendor), nil
	}
	matches, _ := filepath.Glob(filepath.Join(RunDir, "*", "admin.sock"))
	switch len(matches) {
	case 0:
		return "", errors.New("no leaseholdd admin socket found under " + RunDir + "; is leaseholdd running?")
	case 1:
		return matches[0], nil
	default:
		return "", fmt.Errorf("several leaseholdd daemons are running (%v); choose one with --vendor", matches)
	}
}

// New returns an admin API client that talks to the socket.
func New(socket string) adminv1alphaconnect.AdminServiceClient {
	hc := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socket)
			},
		},
		Timeout: 30 * time.Second,
	}
	// The host is ignored; requests go to the socket.
	return adminv1alphaconnect.NewAdminServiceClient(connect.NewClient(connecthttp.NewTransport(hc, "http://leaseholdd")))
}
