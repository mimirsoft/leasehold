// SPDX-License-Identifier: Apache-2.0

package client

import (
	"errors"
	"fmt"
	"time"

	leasev1 "github.com/mimirsoft/leasehold/gen/leasehold/v1alpha"
)

// ErrNoServer means no license server could be used: none was configured or found, or
// none of them answered and proved itself. When servers were tried, the error also
// wraps each one's failure (for example ErrUntrusted).
var ErrNoServer = errors.New("leasehold: no license server available")

// ErrLeaseLost is what Lease.Err returns once Lost is closed.
var ErrLeaseLost = errors.New("leasehold: lease lost")

// ErrDenied matches every DeniedError. The errors below match the denials with that
// reason, so callers can write errors.Is(err, client.ErrAllSeatsInUse).
var (
	ErrDenied = errors.New("leasehold: denied")
	// ErrNoSuchFeature: the feature isn't in any active license.
	ErrNoSuchFeature = errors.New("leasehold: no such feature")
	// ErrAllSeatsInUse: every seat is taken; DeniedError.Holders says by whom.
	ErrAllSeatsInUse = errors.New("leasehold: all seats in use")
	// ErrVersionNotCovered: Config.ProductVersion is newer than the license allows.
	ErrVersionNotCovered = errors.New("leasehold: product version not covered")
	// ErrExpired: the license or feature has expired.
	ErrExpired = errors.New("leasehold: license expired")
	// ErrLicenseInactive: the license is installed but inactive (host mismatch, clock
	// tampering, an integrity violation, ...); DeniedError.Detail says why.
	ErrLicenseInactive = errors.New("leasehold: license inactive")
	// ErrRevoked: an administrator revoked the lease.
	ErrRevoked = errors.New("leasehold: lease revoked")
	// ErrLeaseExpired: the server no longer knows the lease (it expired before a renewal
	// arrived).
	ErrLeaseExpired = errors.New("leasehold: lease expired on the server")
)

var denialErrors = map[leasev1.DenialReason]error{
	leasev1.DenialReason_DENIAL_REASON_NO_SUCH_FEATURE:     ErrNoSuchFeature,
	leasev1.DenialReason_DENIAL_REASON_ALL_SEATS_IN_USE:    ErrAllSeatsInUse,
	leasev1.DenialReason_DENIAL_REASON_VERSION_NOT_COVERED: ErrVersionNotCovered,
	leasev1.DenialReason_DENIAL_REASON_EXPIRED:             ErrExpired,
	leasev1.DenialReason_DENIAL_REASON_LICENSE_INACTIVE:    ErrLicenseInactive,
	leasev1.DenialReason_DENIAL_REASON_REVOKED:             ErrRevoked,
	leasev1.DenialReason_DENIAL_REASON_LEASE_EXPIRED:       ErrLeaseExpired,
}

// SeatHolder is someone holding seats, as the server reports them.
type SeatHolder struct {
	User, Host string
	Since      time.Time
}

// DeniedError is a refusal from a trusted server.
type DeniedError struct {
	// Reason is one of the Err* values above, or ErrDenied for a reason this SDK
	// doesn't know.
	Reason error
	// Detail is the server's explanation, for example why a license is inactive.
	Detail string
	// Holders are the current seat holders, for ErrAllSeatsInUse.
	Holders []SeatHolder
	// Server is the address that refused.
	Server string
}

func (e *DeniedError) Error() string {
	msg := fmt.Sprintf("%v (server %s)", e.Reason, e.Server)
	if e.Detail != "" {
		msg += ": " + e.Detail
	}
	return msg
}

// Unwrap returns the reason, so errors.Is matches it.
func (e *DeniedError) Unwrap() error { return e.Reason }

// Is matches ErrDenied as well as the reason.
func (e *DeniedError) Is(target error) bool { return target == ErrDenied }

func deniedError(d *leasev1.Denial, server string) *DeniedError {
	e := &DeniedError{Reason: ErrDenied, Detail: d.GetDetail(), Server: server}
	if r, ok := denialErrors[d.GetReason()]; ok {
		e.Reason = r
	}
	for _, h := range d.GetHolders() {
		e.Holders = append(e.Holders, SeatHolder{User: h.GetUser(), Host: h.GetHost(), Since: h.GetSince().AsTime()})
	}
	return e
}
