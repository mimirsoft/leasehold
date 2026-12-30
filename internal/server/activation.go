// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"fmt"

	"connectrpc.com/connect/v2"

	adminv1 "github.com/mimirsoft/leasehold/gen/leasehold/admin/v1alpha"
	"github.com/mimirsoft/leasehold/internal/ulid"
	"github.com/mimirsoft/leasehold/pkg/activation"
	"github.com/mimirsoft/leasehold/pkg/hostid"
	"github.com/mimirsoft/leasehold/pkg/instancekey"
)

// ensureInstanceKey loads the instance key, generating it on first start.
func (d *Daemon) ensureInstanceKey(ctx context.Context) error {
	pub, err := d.keys.Public(ctx)
	if errors.Is(err, instancekey.ErrNoKey) {
		fp, cerr := d.fingerprint()
		if cerr != nil {
			return cerr
		}
		if pub, err = d.keys.Create(ctx, fp); err != nil {
			return fmt.Errorf("creating instance key: %w", err)
		}
		d.log.Info("generated instance key", "key_id", pub.ID(), "alg", pub.Alg, "storage", d.keys.Kind())
	} else if err != nil {
		return fmt.Errorf("loading instance key: %w", err)
	}
	if _, ok := d.keys.(*instancekey.PlainFileStore); ok {
		d.log.Warn("instance key is stored unsealed; this is for development only until sealed storage lands (Phase 1 task 7a)")
	}
	d.instanceKey = pub
	return nil
}

// fingerprint collects the current host fingerprint.
func (d *Daemon) fingerprint() (*hostid.Fingerprint, error) {
	return hostid.Collect(d.host)
}

// generateActivation builds and signs an activation request (design §4).
func (d *Daemon) generateActivation(ctx context.Context) (*adminv1.GenerateActivationResponse, error) {
	fp, err := d.fingerprint()
	if err != nil {
		return nil, err
	}
	if fp.Platform.Container != "" {
		return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Sprintf(
			"leaseholdd is running in a %s container, where host fingerprints are meaningless; run it on a VM or bare metal (decision D4)", fp.Platform.Container))
	}
	if len(fp.Components) == 0 {
		return nil, connect.NewError(connect.CodeFailedPrecondition, "no host identifiers could be read")
	}
	signer, err := d.keys.Open(ctx, fp)
	if err != nil {
		return nil, fmt.Errorf("unlocking instance key: %w", err)
	}
	defer signer.Close() //nolint:errcheck // wiping can't fail in a way we can act on
	now := d.now()
	req := activation.New(ulid.New(now), d.cfg.Vendor, d.instanceKey, fp, "leaseholdd/"+d.version, now)
	data, err := activation.Sign(req, signer)
	if err != nil {
		return nil, err
	}
	resp := &adminv1.GenerateActivationResponse{
		Request:        data,
		ComponentKinds: map[string]int32{},
		Virtualization: fp.Platform.Virtualization,
		Privileged:     fp.Platform.Privileged,
		Notes:          fp.Notes,
	}
	for k, n := range fp.Kinds() {
		resp.ComponentKinds[k] = int32(n) //nolint:gosec // a handful of components
	}
	d.log.Info("generated activation request", "request_id", req.RequestID, "components", len(req.HostID.Components))
	return resp, nil
}
