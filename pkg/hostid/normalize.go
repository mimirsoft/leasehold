// SPDX-License-Identifier: Apache-2.0

package hostid

import (
	"net"
	"regexp"
	"strings"
)

// Placeholder values shipped by firmware and OEM images. They identify nothing, so
// they're discarded. Extend these lists through issues as new ones are found.
var (
	blockedUUIDs = map[string]bool{
		"00000000-0000-0000-0000-000000000000": true,
		"ffffffff-ffff-ffff-ffff-ffffffffffff": true,
		"03000200-0400-0500-0006-000700080009": true,
		"00020003-0004-0005-0006-000700080009": true,
	}
	blockedSerials = map[string]bool{
		"TO BE FILLED BY O.E.M.":   true,
		"DEFAULT STRING":           true,
		"SYSTEM SERIAL NUMBER":     true,
		"BASE BOARD SERIAL NUMBER": true,
		"CHASSIS SERIAL NUMBER":    true,
		"SERIAL NUMBER":            true,
		"0123456789":               true,
		"123456789":                true,
		"NONE":                     true,
		"NOT SPECIFIED":            true,
		"NOT APPLICABLE":           true,
		"N/A":                      true,
		"OEM":                      true,
		"O.E.M.":                   true,
		"EMPTY":                    true,
		"UNKNOWN":                  true,
		"INVALID":                  true,
	}
	// Generic serials of emulated disks: identical across every VM of that type.
	blockedDiskSerial = regexp.MustCompile(`^(QEMU_HARDDISK|QEMU_DVD-ROM|VBOX_HARDDISK|VBOX_CD-ROM|QM0000\d|DRIVE-SCSI\d.*|VIRTUAL_DISK)$`)

	uuidRe      = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	machineIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// cleanString trims whitespace and NUL bytes (device-tree strings are NUL-terminated).
func cleanString(s string) string {
	return strings.Trim(s, " \t\r\n\x00")
}

func normalizeUUID(s string) (string, bool) {
	v := strings.ToLower(cleanString(s))
	if !uuidRe.MatchString(v) || blockedUUIDs[v] {
		return "", false
	}
	return v, true
}

// normalizeSerial collapses internal whitespace and uppercases. Values that are
// placeholders, shorter than 4 characters, or a single repeated character are discarded.
func normalizeSerial(s string) (string, bool) {
	v := strings.ToUpper(strings.Join(strings.Fields(cleanString(s)), " "))
	if len(v) < 4 || blockedSerials[v] || strings.Count(v, v[:1]) == len(v) {
		return "", false
	}
	return v, true
}

func normalizeDiskSerial(s string) (string, bool) {
	v, ok := normalizeSerial(s)
	if !ok || blockedDiskSerial.MatchString(v) {
		return "", false
	}
	return v, true
}

func normalizeMachineID(s string) (string, bool) {
	v := strings.ToLower(cleanString(s))
	if !machineIDRe.MatchString(v) || strings.Count(v, "0") == len(v) {
		return "", false
	}
	return v, true
}

// normalizeVolumeUUID accepts any filesystem UUID format (vfat "ABCD-1234", xfs, ext4,
// btrfs) and lowercases it.
func normalizeVolumeUUID(s string) (string, bool) {
	v := strings.ToLower(cleanString(s))
	if v == "" || len(v) > 64 || strings.ContainsAny(v, " \t") {
		return "", false
	}
	return v, true
}

// normalizeMAC accepts only globally unique, unicast 48-bit addresses: locally
// administered addresses (bit 0x02 of the first octet) are random or software-assigned.
func normalizeMAC(hw net.HardwareAddr) (string, bool) {
	if len(hw) != 6 || hw[0]&0x01 != 0 || hw[0]&0x02 != 0 {
		return "", false
	}
	if strings.Count(string(hw), "\x00") == 6 {
		return "", false
	}
	return hw.String(), true
}
