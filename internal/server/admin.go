// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"

	"google.golang.org/protobuf/types/known/timestamppb"

	adminv1 "github.com/mimirsoft/leasehold/gen/leasehold/admin/v1alpha"
	"github.com/mimirsoft/leasehold/gen/leasehold/admin/v1alpha/adminv1alphaconnect"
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
	return &adminv1.StatusResponse{
		Version:           a.d.version,
		Vendor:            a.d.cfg.Vendor,
		StartedAt:         timestamppb.New(a.d.started),
		SchemaVersion:     int64(schema),
		LicensesInstalled: int64(n),
		DataDir:           a.d.cfg.DataDir,
	}, nil
}
