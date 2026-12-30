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
	"github.com/mimirsoft/leasehold/pkg/license"
)

// errNoInstanceKey is returned by operations that need the instance key before one
// could be created.
var errNoInstanceKey = connect.NewError(connect.CodeFailedPrecondition,
	"this leaseholdd has no instance key yet: no host identifiers could be read (see lhctl status)")

// ensureInstanceKey loads the instance key, generating it on first start. Without
// usable host identifiers (for example in a container, decision D4) no key is created;
// the daemon still starts, and activation is refused until that's fixed.
func (d *Daemon) ensureInstanceKey(ctx context.Context) error {
	d.ensureMu.Lock()
	defer d.ensureMu.Unlock()
	pub, err := d.keys.Public(ctx)
	switch {
	case err == nil:
	case errors.Is(err, instancekey.ErrNoKey):
		fp, cerr := d.fingerprint()
		if cerr != nil {
			return cerr
		}
		if fp.Platform.Container != "" {
			d.setKey(license.PublicKey{}, fmt.Sprintf("running in a %s container, where host identifiers are meaningless (decision D4)", fp.Platform.Container))
			d.log.Warn("not creating an instance key", "reason", d.problem())
			return nil
		}
		pub, err = d.keys.Create(ctx, fp)
		if errors.Is(err, instancekey.ErrNoComponents) {
			d.setKey(license.PublicKey{}, "no host identifiers could be read")
			d.log.Warn("not creating an instance key", "reason", d.problem(), "notes", fp.Notes)
			return nil
		}
		if err != nil {
			return fmt.Errorf("creating instance key: %w", err)
		}
		d.log.Info("generated instance key", "key_id", pub.ID(), "alg", pub.Alg)
		defer d.requestRotation()
	default:
		return fmt.Errorf("loading instance key: %w", err)
	}
	d.setKey(pub, "")
	d.log.Info("instance key", "key_id", pub.ID(), "storage", d.keys.Kind())
	if _, ok := d.keys.(*instancekey.PlainFileStore); ok {
		d.log.Warn("instance key is stored unsealed (PlainFileStore): for tests only")
	}
	return nil
}

func (d *Daemon) setKey(pub license.PublicKey, problem string) {
	d.keyMu.Lock()
	defer d.keyMu.Unlock()
	d.instanceKey, d.keyProblem = pub, problem
}

// instKey returns the instance public key (zero if none exists yet).
func (d *Daemon) instKey() license.PublicKey {
	d.keyMu.RLock()
	defer d.keyMu.RUnlock()
	return d.instanceKey
}

func (d *Daemon) problem() string {
	d.keyMu.RLock()
	defer d.keyMu.RUnlock()
	return d.keyProblem
}

func (d *Daemon) haveInstanceKey() bool { return d.instKey().Key != "" }

// keyUnlocks reports whether the instance key unseals on the current host.
func (d *Daemon) keyUnlocks(ctx context.Context) (bool, string) {
	if !d.haveInstanceKey() {
		return false, d.problem()
	}
	fp, err := d.fingerprint()
	if err != nil {
		return false, err.Error()
	}
	signer, err := d.keys.Open(ctx, fp)
	if err != nil {
		return false, err.Error()
	}
	_ = signer.Close()
	return true, ""
}

// fingerprint collects the current host fingerprint.
func (d *Daemon) fingerprint() (*hostid.Fingerprint, error) {
	return hostid.Collect(d.host)
}

// generateActivation builds and signs an activation request (design §4).
func (d *Daemon) generateActivation(ctx context.Context) (*adminv1.GenerateActivationResponse, error) {
	if !d.haveInstanceKey() {
		if err := d.ensureInstanceKey(ctx); err != nil {
			return nil, err
		}
	}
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
	if !d.haveInstanceKey() {
		return nil, errNoInstanceKey
	}
	signer, err := d.keys.Open(ctx, fp)
	if err != nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, "unlocking instance key: "+err.Error())
	}
	defer signer.Close() //nolint:errcheck // wiping can't fail in a way we can act on
	now := d.now()
	req := activation.New(ulid.New(now), d.cfg.Vendor, d.instKey(), fp, "leaseholdd/"+d.version, now)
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
