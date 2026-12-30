// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package hostid

import (
	"errors"
	"net"
)

// permAddr is only implemented on Linux, the only supported server platform (ADR-0004).
func permAddr(string) (net.HardwareAddr, error) {
	return nil, errors.New("hostid: permanent MAC lookup is only supported on Linux")
}
