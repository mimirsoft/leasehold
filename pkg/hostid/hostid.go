// SPDX-License-Identifier: Apache-2.0

// Package hostid computes the host fingerprint that binds a license to one leaseholdd
// server (scheme "lh1", Phase 1 design §3). It collects hardware and OS identifiers
// from sysfs, procfs, and udev, normalizes them, hashes them per vendor, and scores a
// host against a license's bound fingerprint.
//
// Raw component values (serial numbers, MAC addresses) are needed only to hash them and
// to seal the instance key (docs/design/instance-key.md §4). They must never be logged,
// written to disk, or sent anywhere.
package hostid

import (
	"crypto/sha256"
	"encoding/base64"
	"slices"
	"strings"

	"github.com/mimirsoft/leasehold/pkg/license"
)

// Scheme is the fingerprint scheme identifier stored in licenses.
const Scheme = license.HostIDScheme

// Component kinds.
const (
	KindSMBIOSUUID   = "smbios-uuid"
	KindSystemSerial = "system-serial"
	KindDiskSerial   = "disk-serial"
	KindMachineID    = "machine-id"
	KindVolumeUUID   = "volume-uuid"
	KindMAC          = "mac"
)

// StrongWeight is the minimum weight of a "strong" component.
const StrongWeight = 3

var weights = map[string]int{
	KindSMBIOSUUID:   4,
	KindSystemSerial: 3,
	KindDiskSerial:   3,
	KindMachineID:    2,
	KindVolumeUUID:   1,
	KindMAC:          1,
}

// Weight returns the weight of one component of the given kind. Unknown kinds weigh 0,
// so licenses from newer issuers with new kinds still verify.
func Weight(kind string) int { return weights[kind] }

// kindCap is the most a kind can contribute in total, however many components of that
// kind exist: MACs are capped at 2 points, and every other kind at its own weight (so
// two RAID member disks, or product and board serials, count once).
func kindCap(kind string) int {
	if kind == KindMAC {
		return 2
	}
	return Weight(kind)
}

// Component is one raw, normalized identifier. Value is sensitive; see the package doc.
type Component struct {
	Kind  string
	Value string
	// Source says where the value came from, for diagnostics. It never contains the value.
	Source string
}

// Virtualization values reported in Platform.
const (
	VirtNone       = "none"
	VirtOther      = "other"
	VirtKVM        = "kvm"
	VirtVMware     = "vmware"
	VirtHyperV     = "hyperv"
	VirtXen        = "xen"
	VirtVirtualBox = "virtualbox"
	VirtParallels  = "parallels"
	VirtAmazon     = "amazon"
	VirtGoogle     = "google"
	VirtOpenStack  = "openstack"
	VirtNutanix    = "nutanix"
)

// Platform describes the host; it goes into activation requests unhashed.
type Platform struct {
	Arch           string
	Kernel         string
	Virtualization string
	// Container is empty on a normal host, otherwise "docker", "podman", "kubernetes",
	// "lxc", or "containerd". Fingerprints are meaningless inside containers (D4).
	Container string
	// Privileged reports whether root-only identifiers (SMBIOS UUID and serials) were
	// readable, i.e. the process runs as root or has CAP_DAC_READ_SEARCH.
	Privileged bool
}

// Fingerprint is the result of Collect.
type Fingerprint struct {
	Components []Component
	Platform   Platform
	// Notes explain components that are missing or were discarded. They never contain values.
	Notes []string
}

// Hash returns the lh1 hash of a normalized component value for one vendor:
// base64url(SHA-256("lh1" 0x00 vendor 0x00 kind 0x00 value)[0:16]).
func Hash(vendor, kind, value string) string {
	h := sha256.New()
	for i, s := range []string{Scheme, vendor, kind, value} {
		if i > 0 {
			h.Write([]byte{0})
		}
		h.Write([]byte(s))
	}
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil)[:16])
}

// Hashed returns the fingerprint's components hashed for vendor, de-duplicated and
// sorted by kind and hash, ready to put in an activation request or license.
func (f *Fingerprint) Hashed(vendor string) []license.HostComponent {
	out := make([]license.HostComponent, 0, len(f.Components))
	for _, c := range f.Components {
		out = append(out, license.HostComponent{Kind: c.Kind, Hash: Hash(vendor, c.Kind, c.Value)})
	}
	slices.SortFunc(out, func(a, b license.HostComponent) int {
		if c := strings.Compare(a.Kind, b.Kind); c != 0 {
			return c
		}
		return strings.Compare(a.Hash, b.Hash)
	})
	return slices.Compact(out)
}

// Kinds returns how many components of each kind were collected, for display.
func (f *Fingerprint) Kinds() map[string]int {
	out := map[string]int{}
	for _, c := range f.Components {
		out[c.Kind]++
	}
	return out
}
