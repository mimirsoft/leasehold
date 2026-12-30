// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"fmt"
	"strings"

	"google.golang.org/protobuf/types/known/timestamppb"

	adminv1 "github.com/mimirsoft/leasehold/gen/leasehold/admin/v1alpha"
	"github.com/mimirsoft/leasehold/gen/leasehold/admin/v1alpha/adminv1alphaconnect"
	"github.com/mimirsoft/leasehold/internal/secmem"
)

// adminService implements the admin API served on the unix socket.
type adminService struct {
	adminv1alphaconnect.UnimplementedAdminServiceHandler
	d *Daemon
}

func (a *adminService) Status(ctx context.Context, _ *adminv1.StatusRequest) (*adminv1.StatusResponse, error) {
	schema, err := a.d.store.SchemaVersion(ctx)
	if err != nil {
		return nil, err
	}
	n, err := a.d.store.CountLicenses(ctx)
	if err != nil {
		return nil, err
	}
	resp := &adminv1.StatusResponse{
		Version:            a.d.version,
		Vendor:             a.d.cfg.Vendor,
		StartedAt:          timestamppb.New(a.d.started),
		SchemaVersion:      int64(schema),
		LicensesInstalled:  int64(n),
		DataDir:            a.d.cfg.DataDir,
		InstanceKeyId:      a.d.instKey().ID(),
		InstanceKeyStorage: a.d.keys.Kind(),
	}
	resp.InstanceKeyUnlocks, resp.InstanceKeyProblem = a.d.keyUnlocks(ctx)
	resp.MemoryProtection = memoryProtection()
	if addr := a.d.listenAddr.Load(); addr != nil {
		resp.ListenAddress = *addr
	}
	resp.LeasesActive = int64(len(a.d.engine.Live(a.d.now())))
	resp.ChainSeq = a.d.store.Head().Seq
	all, unacked := a.d.violationCounts()
	resp.IntegrityViolations, resp.IntegrityUnacknowledged = int64(all), int64(unacked)
	if b := a.d.beaconState.Load(); b != nil {
		resp.Beacon = *b
	}
	clk := a.d.clockState()
	resp.VerifiedTime, resp.SystemTime = timestamppb.New(clk.Verified), timestamppb.New(clk.System)
	resp.ClockProblem, resp.ClockWarning = clk.Problem, clk.Warning
	cur, _, problem := a.d.sessions()
	resp.SessionProblem = problem
	if cur != nil {
		resp.SessionKeyId = cur.cert.SessionKey.ID()
		resp.SessionNotAfter = timestamppb.New(cur.cert.NotAfter.Time)
	}
	return resp, nil
}

func (a *adminService) GenerateActivation(ctx context.Context, _ *adminv1.GenerateActivationRequest) (*adminv1.GenerateActivationResponse, error) {
	return a.d.generateActivation(ctx)
}

func (a *adminService) InstallLicense(ctx context.Context, req *adminv1.InstallLicenseRequest) (*adminv1.InstallLicenseResponse, error) {
	return a.d.installLicense(ctx, req.GetFile(), req.GetVendorKey())
}

func (a *adminService) ListLicenses(ctx context.Context, _ *adminv1.ListLicensesRequest) (*adminv1.ListLicensesResponse, error) {
	all, err := a.d.evaluateAll(ctx)
	if err != nil {
		return nil, err
	}
	return &adminv1.ListLicensesResponse{Licenses: all}, nil
}

// memoryProtection describes how key material is protected in memory (instance-key.md §5.4).
func memoryProtection() string {
	parts := []string{"process non-dumpable"}
	if secmem.Dumpable() {
		parts[0] = "WARNING: process is dumpable (core dumps and same-user ptrace possible)"
	}
	if n := secmem.LockFailures(); n > 0 {
		parts = append(parts, fmt.Sprintf("WARNING: %d key buffers not locked in RAM (raise LimitMEMLOCK)", n))
	} else {
		parts = append(parts, "keys locked in RAM")
	}
	return strings.Join(parts, "; ")
}
