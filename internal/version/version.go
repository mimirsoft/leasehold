// SPDX-License-Identifier: Apache-2.0

// Package version holds build metadata injected at link time.
package version

// Version is set via -ldflags "-X github.com/mimirsoft/leasehold/internal/version.Version=...".
var Version = "dev"

// String returns a human-readable version line for the named binary.
func String(binary string) string {
	return binary + " " + Version
}
