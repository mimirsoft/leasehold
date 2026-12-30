// SPDX-License-Identifier: Apache-2.0

// Package activation implements activation requests (.lhreq): the file a leaseholdd
// instance produces so its vendor can issue a license bound to it (Phase 1 design §4).
//
// A request is signed by the instance key it names. That proves possession: nobody can
// obtain a license for an instance key they don't hold. A request is produced by the
// customer, so its contents are claims, not vendor-trusted facts; the vendor reviews the
// platform facts when issuing.
package activation

import (
	"bytes"
	"crypto"
	"encoding/json"
	"fmt"
	"regexp"
	"time"

	"github.com/mimirsoft/leasehold/internal/armor"
	"github.com/mimirsoft/leasehold/pkg/hostid"
	"github.com/mimirsoft/leasehold/pkg/jcs"
	"github.com/mimirsoft/leasehold/pkg/license"
)

// Label is the armor label of activation request blocks.
const Label = "ACTIVATION REQUEST"

// FormatVersion is the request format version this package reads and writes.
const FormatVersion = 1

const signingDomain = "leasehold-activation-v1"

// Request is the signed payload of an activation request.
type Request struct {
	FormatVersion int               `json:"format_version"`
	RequestID     string            `json:"request_id"`
	Vendor        string            `json:"vendor"`
	CreatedAt     license.Time      `json:"created_at"`
	InstanceKey   license.PublicKey `json:"instance_key"`
	HostID        HostID            `json:"hostid"`
	Platform      Platform          `json:"platform"`
	// Tool identifies the software that produced the request, e.g. "leaseholdd/0.1.0".
	Tool string `json:"tool"`
}

// HostID is the requesting server's hashed fingerprint (hashed for Vendor).
type HostID struct {
	Scheme     string                  `json:"scheme"`
	Components []license.HostComponent `json:"components"`
}

// Platform holds unhashed facts about the server, shown to the vendor at issue time.
type Platform struct {
	Arch           string `json:"arch"`
	Kernel         string `json:"kernel"`
	Virtualization string `json:"virtualization"`
	Container      string `json:"container,omitempty"`
	Privileged     bool   `json:"privileged"`
}

var (
	vendorRe = regexp.MustCompile(`^[a-z0-9-]{2,64}$`)
	idRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	kindRe   = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
)

// New builds a request from a collected fingerprint.
func New(requestID, vendor string, instanceKey license.PublicKey, fp *hostid.Fingerprint, tool string, now time.Time) *Request {
	return &Request{
		FormatVersion: FormatVersion,
		RequestID:     requestID,
		Vendor:        vendor,
		CreatedAt:     license.NewTime(now),
		InstanceKey:   instanceKey,
		HostID:        HostID{Scheme: hostid.Scheme, Components: fp.Hashed(vendor)},
		Platform: Platform{
			Arch:           fp.Platform.Arch,
			Kernel:         fp.Platform.Kernel,
			Virtualization: fp.Platform.Virtualization,
			Container:      fp.Platform.Container,
			Privileged:     fp.Platform.Privileged,
		},
		Tool: tool,
	}
}

// Validate checks the request's schema.
func (r *Request) Validate() error {
	var problems []string
	add := func(ok bool, msg string) {
		if !ok {
			problems = append(problems, msg)
		}
	}
	if r.FormatVersion != FormatVersion {
		return fmt.Errorf("%w: format_version %d", license.ErrUnsupportedVersion, r.FormatVersion)
	}
	add(idRe.MatchString(r.RequestID), "request_id is malformed")
	add(vendorRe.MatchString(r.Vendor), "vendor is malformed")
	add(!r.CreatedAt.IsZero(), "created_at is missing")
	if err := r.InstanceKey.Validate(); err != nil {
		add(false, "instance_key: "+err.Error())
	}
	add(r.HostID.Scheme == hostid.Scheme, `hostid.scheme must be "lh1"`)
	for _, c := range r.HostID.Components {
		add(kindRe.MatchString(c.Kind) && len(c.Hash) == 22, "hostid component "+c.Kind+" is malformed")
	}
	add(len(r.Tool) <= 128 && len(r.Platform.Kernel) <= 128, "tool or kernel string too long")
	if len(problems) > 0 {
		return fmt.Errorf("%w: activation request: %v", license.ErrInvalid, problems)
	}
	return nil
}

// Sign returns the armored request signed by signer, which must hold r.InstanceKey.
func Sign(r *Request, signer crypto.Signer) ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	pub, err := license.PublicKeyOf(signer)
	if err != nil {
		return nil, err
	}
	if !pub.Equal(r.InstanceKey) {
		return nil, fmt.Errorf("%w: signer is not the request's instance key", license.ErrInvalid)
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	canonical, err := jcs.Transform(raw)
	if err != nil {
		return nil, err
	}
	alg, sig, err := license.SignWith(signer, signingInput(canonical))
	if err != nil {
		return nil, err
	}
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, canonical, "", "  "); err != nil {
		return nil, err
	}
	return armor.Format(Label, pretty.Bytes(), alg, pub.ID(), sig), nil
}

// Parse reads exactly one request from data and verifies its proof-of-possession
// signature against the instance key it contains.
func Parse(data []byte) (*Request, error) {
	blocks, err := armor.Parse(data, Label)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", license.ErrMalformed, err)
	}
	if len(blocks) != 1 {
		return nil, fmt.Errorf("%w: expected one activation request, found %d", license.ErrMalformed, len(blocks))
	}
	b := blocks[0]
	value, err := jcs.Parse(b.Payload)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", license.ErrMalformed, err)
	}
	canonical, err := jcs.Encode(value)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", license.ErrMalformed, err)
	}
	var r Request
	if err := json.Unmarshal(canonical, &r); err != nil {
		return nil, fmt.Errorf("%w: %w", license.ErrInvalid, err)
	}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	if b.Alg != r.InstanceKey.Alg || b.KeyID != r.InstanceKey.ID() {
		return nil, fmt.Errorf("%w: signature does not name the request's instance key", license.ErrBadSignature)
	}
	if err := r.InstanceKey.Verify(signingInput(canonical), b.Signature); err != nil {
		return nil, err
	}
	return &r, nil
}

func signingInput(canonical []byte) []byte {
	return append([]byte(signingDomain+"\x00"), canonical...)
}
