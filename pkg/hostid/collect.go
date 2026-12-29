// SPDX-License-Identifier: Apache-2.0

package hostid

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path"
	"runtime"
	"slices"
	"strings"
)

// Source is where Collect reads from. System returns the real one; tests use fixtures.
type Source struct {
	// FS is rooted at the host's "/". It must support fs.ReadLink.
	FS fs.FS
	// PermAddr returns an interface's permanent (burned-in) MAC address, or an error if
	// the driver doesn't report one. May be nil.
	PermAddr func(ifname string) (net.HardwareAddr, error)
	// Getenv reads environment variables. May be nil.
	Getenv func(string) string
	// Arch is the CPU architecture (GOARCH).
	Arch string
}

// System returns the Source for the running host.
func System() Source {
	return Source{FS: os.DirFS("/"), PermAddr: permAddr, Getenv: os.Getenv, Arch: runtime.GOARCH}
}

// Collect gathers the host's fingerprint. Missing or unreadable identifiers are not
// errors: they're explained in Fingerprint.Notes, and callers decide whether what was
// collected is enough (for example, by checking for a strong component).
func Collect(src Source) (*Fingerprint, error) {
	if src.FS == nil {
		return nil, errors.New("hostid: Source.FS is nil")
	}
	c := &collector{src: src, fp: &Fingerprint{}}
	c.platform()
	c.dmi()
	c.machineID()
	c.storage()
	c.network()
	return c.fp, nil
}

type collector struct {
	src Source
	fp  *Fingerprint
}

func (c *collector) read(p string) (string, error) {
	b, err := fs.ReadFile(c.src.FS, p)
	return cleanString(string(b)), err
}

func (c *collector) exists(p string) bool {
	_, err := fs.Stat(c.src.FS, p)
	return err == nil
}

func (c *collector) readLink(p string) (string, error) {
	return fs.ReadLink(c.src.FS, p)
}

func (c *collector) note(format string, args ...any) {
	c.fp.Notes = append(c.fp.Notes, fmt.Sprintf(format, args...))
}

func (c *collector) add(kind, value, source string) {
	for _, existing := range c.fp.Components {
		if existing.Kind == kind && existing.Value == value {
			return
		}
	}
	c.fp.Components = append(c.fp.Components, Component{Kind: kind, Value: value, Source: source})
}

func (c *collector) platform() {
	p := &c.fp.Platform
	p.Arch = c.src.Arch
	p.Kernel, _ = c.read("proc/sys/kernel/osrelease")
	p.Virtualization = c.detectVirt()
	p.Container = c.detectContainer()
	if p.Container != "" {
		c.note("running in a %s container: hardware identifiers are not meaningful here", p.Container)
	}
}

// dmi collects the SMBIOS UUID and serials, or the device-tree serial on boards
// without SMBIOS (Phase 1 design §3.1).
func (c *collector) dmi() {
	const dir = "sys/class/dmi/id/"
	uuid, err := c.read(dir + "product_uuid")
	switch {
	case err == nil:
		c.fp.Platform.Privileged = true
		if v, ok := normalizeUUID(uuid); ok {
			c.add(KindSMBIOSUUID, v, dir+"product_uuid")
		} else {
			c.note("smbios-uuid: placeholder or malformed value discarded")
		}
	case errors.Is(err, fs.ErrPermission):
		c.note("smbios-uuid, system-serial: need root or CAP_DAC_READ_SEARCH")
	default:
		c.note("smbios-uuid: no SMBIOS data")
	}
	for _, name := range []string{"product_serial", "board_serial"} {
		s, err := c.read(dir + name)
		if err != nil {
			continue
		}
		if v, ok := normalizeSerial(s); ok {
			c.add(KindSystemSerial, v, dir+name)
		} else {
			c.note("system-serial: placeholder value in %s discarded", name)
		}
	}
	if s, err := c.read("proc/device-tree/serial-number"); err == nil {
		if v, ok := normalizeSerial(s); ok {
			c.add(KindSystemSerial, v, "proc/device-tree/serial-number")
		}
	}
}

func (c *collector) machineID() {
	for _, p := range []string{"etc/machine-id", "var/lib/dbus/machine-id"} {
		s, err := c.read(p)
		if err != nil {
			continue
		}
		if v, ok := normalizeMachineID(s); ok {
			c.add(KindMachineID, v, p)
			return
		}
		c.note("machine-id: uninitialized or malformed value in %s", p)
	}
	c.note("machine-id: not found")
}

// storage collects the root filesystem's UUID and the serials of the physical disks
// behind it, through partitions, device-mapper (LVM, LUKS), and md RAID (§3.2).
func (c *collector) storage() {
	data, err := c.read("proc/self/mountinfo")
	if err != nil {
		c.note("storage: cannot read mountinfo")
		return
	}
	root, ok := rootMount(parseMountinfo(data))
	if !ok {
		c.note("storage: no mount for /")
		return
	}
	majMin, ok := c.blockDevice(root)
	if !ok {
		return
	}
	link, err := c.readLink("sys/dev/block/" + majMin)
	if err != nil {
		c.note("storage: root device %s not in sysfs", majMin)
		return
	}
	devPath := path.Join("sys/dev/block", link)

	if uuid := c.volumeUUID(majMin, path.Base(devPath)); uuid != "" {
		c.add(KindVolumeUUID, uuid, "root filesystem")
	} else {
		c.note("volume-uuid: not found for root filesystem")
	}

	disks := c.leafDisks(devPath, 0)
	if len(disks) == 0 {
		c.note("disk-serial: no physical disk found under root device")
	}
	for _, d := range disks {
		if v, src := c.diskSerial(d); v != "" {
			c.add(KindDiskSerial, v, src)
		} else {
			c.note("disk-serial: no usable serial for %s", path.Base(d))
		}
	}
}

// blockDevice returns the major:minor of the block device holding the root filesystem.
// Filesystems like btrfs report an anonymous device (major 0) in mountinfo; for those
// the mount source names the real device.
func (c *collector) blockDevice(m mountEntry) (string, bool) {
	if !strings.HasPrefix(m.majMin, "0:") {
		return m.majMin, true
	}
	name, ok := strings.CutPrefix(m.source, "/dev/")
	if !ok {
		c.note("storage: root filesystem %s (%s) is not on a block device", m.fsType, m.source)
		return "", false
	}
	if target, err := c.readLink("dev/" + name); err == nil {
		name = target
	}
	majMin, err := c.read("sys/class/block/" + path.Base(name) + "/dev")
	if err != nil {
		c.note("storage: cannot resolve root device %s", m.source)
		return "", false
	}
	return majMin, true
}

func (c *collector) volumeUUID(majMin, devName string) string {
	if v := c.udevProperty(majMin, "ID_FS_UUID"); v != "" {
		if u, ok := normalizeVolumeUUID(v); ok {
			return u
		}
	}
	entries, err := fs.ReadDir(c.src.FS, "dev/disk/by-uuid")
	if err != nil {
		return ""
	}
	for _, e := range entries {
		if target, err := c.readLink("dev/disk/by-uuid/" + e.Name()); err == nil && path.Base(target) == devName {
			if u, ok := normalizeVolumeUUID(e.Name()); ok {
				return u
			}
		}
	}
	return ""
}

// leafDisks walks from a block device to the physical disks underneath it.
func (c *collector) leafDisks(devPath string, depth int) []string {
	if depth > 8 {
		return nil
	}
	if c.exists(devPath + "/partition") {
		return c.leafDisks(path.Dir(devPath), depth+1)
	}
	slaves, err := fs.ReadDir(c.src.FS, devPath+"/slaves")
	if err == nil && len(slaves) > 0 {
		var out []string
		for _, s := range slaves {
			link, err := c.readLink("sys/class/block/" + s.Name())
			if err != nil {
				continue
			}
			out = append(out, c.leafDisks(path.Join("sys/class/block", link), depth+1)...)
		}
		return out
	}
	return []string{devPath}
}

var byIDSkip = []string{"wwn-", "nvme-eui.", "nvme-nvme.", "dm-", "md-", "lvm-", "usb-"}
var byIDBus = []string{"ata-", "scsi-", "nvme-", "virtio-", "mmc-", "ide-"}

// diskSerial returns a disk's serial and where it came from: the sysfs serial attribute
// (NVMe, eMMC/SD, virtio), then udev's ID_SERIAL_SHORT, then the /dev/disk/by-id name.
func (c *collector) diskSerial(devPath string) (string, string) {
	name := path.Base(devPath)
	for _, p := range []string{devPath + "/device/serial", devPath + "/serial"} {
		if s, err := c.read(p); err == nil {
			if v, ok := normalizeDiskSerial(s); ok {
				return v, "sysfs " + name
			}
		}
	}
	if majMin, err := c.read(devPath + "/dev"); err == nil {
		if v, ok := normalizeDiskSerial(c.udevProperty(majMin, "ID_SERIAL_SHORT")); ok {
			return v, "udev " + name
		}
	}
	entries, err := fs.ReadDir(c.src.FS, "dev/disk/by-id")
	if err != nil {
		return "", ""
	}
	for _, e := range entries {
		id := e.Name()
		if strings.Contains(id, "-part") || slices.ContainsFunc(byIDSkip, func(p string) bool { return strings.HasPrefix(id, p) }) {
			continue
		}
		target, err := c.readLink("dev/disk/by-id/" + id)
		if err != nil || path.Base(target) != name {
			continue
		}
		for _, bus := range byIDBus {
			id = strings.TrimPrefix(id, bus)
		}
		if v, ok := normalizeDiskSerial(id); ok {
			return v, "by-id " + name
		}
	}
	return "", ""
}

func (c *collector) udevProperty(majMin, key string) string {
	data, err := c.read("run/udev/data/b" + majMin)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(data, "\n") {
		if v, ok := strings.CutPrefix(line, "E:"+key+"="); ok {
			return v
		}
	}
	return ""
}

// network collects the permanent MACs of physical, non-USB interfaces (§3.3).
func (c *collector) network() {
	entries, err := fs.ReadDir(c.src.FS, "sys/class/net")
	if err != nil {
		c.note("mac: cannot list network interfaces")
		return
	}
	var macs []string
	for _, e := range entries {
		name := e.Name()
		base := "sys/class/net/" + name
		if link, err := c.readLink(base); err == nil {
			if strings.Contains(link, "/devices/virtual/") || strings.Contains(link, "/usb") {
				continue
			}
		}
		if !c.exists(base + "/device") {
			continue
		}
		var hw net.HardwareAddr
		if c.src.PermAddr != nil {
			hw, _ = c.src.PermAddr(name)
		}
		if len(hw) == 0 || strings.Count(string(hw), "\x00") == len(hw) {
			hw = nil
			if t, _ := c.read(base + "/addr_assign_type"); t == "0" {
				a, _ := c.read(base + "/address")
				hw, _ = net.ParseMAC(a)
			}
		}
		if v, ok := normalizeMAC(hw); ok {
			macs = append(macs, v)
		} else {
			c.note("mac: %s has no permanent, globally unique address", name)
		}
	}
	slices.Sort(macs)
	for _, m := range slices.Compact(macs) {
		c.add(KindMAC, m, "network interface")
	}
}

type mountEntry struct {
	majMin, mountPoint, fsType, source string
}

// parseMountinfo parses /proc/self/mountinfo (proc(5)). Malformed lines are skipped.
func parseMountinfo(data string) []mountEntry {
	var out []mountEntry
	for _, line := range strings.Split(data, "\n") {
		f := strings.Fields(line)
		sep := slices.Index(f, "-")
		if len(f) < 7 || sep < 6 || len(f) < sep+3 {
			continue
		}
		out = append(out, mountEntry{
			majMin:     f[2],
			mountPoint: unescapeMount(f[4]),
			fsType:     f[sep+1],
			source:     f[sep+2],
		})
	}
	return out
}

// rootMount returns the last mount at "/", which is the visible one when mounts stack.
func rootMount(mounts []mountEntry) (mountEntry, bool) {
	for i := len(mounts) - 1; i >= 0; i-- {
		if mounts[i].mountPoint == "/" {
			return mounts[i], true
		}
	}
	return mountEntry{}, false
}

// unescapeMount decodes the octal escapes (\040 for space) used in mountinfo fields.
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+4 <= len(s) && isOctal(s[i+1:i+4]) {
			o := s[i+1 : i+4]
			b.WriteByte((o[0]-'0')<<6 | (o[1]-'0')<<3 | (o[2] - '0'))
			i += 3
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isOctal(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '7' {
			return false
		}
	}
	return len(s) == 3
}
