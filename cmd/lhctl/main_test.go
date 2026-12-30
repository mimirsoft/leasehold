// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	adminv1 "github.com/mimirsoft/leasehold/gen/leasehold/admin/v1alpha"
	"github.com/mimirsoft/leasehold/internal/server"
	"github.com/mimirsoft/leasehold/internal/server/config"
)

func TestStatusAgainstDaemon(t *testing.T) {
	dir := t.TempDir()
	cfg, err := config.Default(config.BuildDefaults{Vendor: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	cfg.DataDir = filepath.Join(dir, "data")
	cfg.AdminSocket = filepath.Join(dir, "admin.sock")
	cfg.Listen = "127.0.0.1:0"
	cfg.Beacon = config.BeaconOff
	d, err := server.New(context.Background(), server.Options{Config: cfg, Version: "v0.0.0-test"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run: %v", err)
		}
	}()

	var out, errOut bytes.Buffer
	deadline := time.Now().Add(5 * time.Second)
	for run([]string{"--socket", cfg.AdminSocket, "status"}, &out, &errOut) != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("lhctl status never succeeded: %s", errOut.String())
		}
		out.Reset()
		errOut.Reset()
		time.Sleep(10 * time.Millisecond)
	}
	for _, want := range []string{"acme", "v0.0.0-test", "instance key:", "licenses installed:  0 (run lhctl activation-request",
		cfg.DataDir, "ok, no findings", "disabled", "clock:               ok\n"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("status output lacks %q:\n%s", want, out.String())
		}
	}

	out.Reset()
	if code := run([]string{"--socket", cfg.AdminSocket, "integrity"}, &out, &errOut); code != 0 ||
		!strings.Contains(out.String(), "verifies") || !strings.Contains(out.String(), "No fork, rollback or clone findings") {
		t.Errorf("integrity: exit %d\n%s%s", code, out.String(), errOut.String())
	}
	errOut.Reset()
	if code := run([]string{"--socket", cfg.AdminSocket, "integrity", "ack"}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "--reason") {
		t.Errorf("ack without a reason: exit %d, %s", code, errOut.String())
	}
	errOut.Reset()
	if code := run([]string{"--socket", cfg.AdminSocket, "integrity", "ack", "--reason", "x"}, &out, &errOut); code != 1 ||
		!strings.Contains(errOut.String(), "no unacknowledged") {
		t.Errorf("ack with nothing to acknowledge: exit %d, %s", code, errOut.String())
	}
}

func TestClockLine(t *testing.T) {
	sys := time.Date(2027, 3, 1, 9, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		st   *adminv1.StatusResponse
		want string
	}{
		{&adminv1.StatusResponse{SystemTime: timestamppb.New(sys), VerifiedTime: timestamppb.New(sys)}, "ok"},
		{&adminv1.StatusResponse{SystemTime: timestamppb.New(sys), VerifiedTime: timestamppb.New(sys.Add(time.Hour))},
			"ok; the system clock is 1h0m0s behind the verified time 2027-03-01T10:00:00Z, which leaseholdd uses"},
		{&adminv1.StatusResponse{ClockProblem: "CLOCK_TAMPERED: x"}, "CLOCK_TAMPERED: x"},
	} {
		if got := clockLine(tc.st); got != tc.want {
			t.Errorf("clockLine = %q, want %q", got, tc.want)
		}
	}
}

func TestErrors(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"--socket", filepath.Join(t.TempDir(), "none.sock"), "status"}, &out, &errOut); code != 1 {
		t.Errorf("status without daemon: exit %d", code)
	}
	if code := run(nil, &out, &errOut); code != 2 {
		t.Errorf("no args: exit %d", code)
	}
	if code := run([]string{"bogus"}, &out, &errOut); code != 2 {
		t.Errorf("unknown command: exit %d", code)
	}
}
