// SPDX-License-Identifier: Apache-2.0

package hostid

import (
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mimirsoft/leasehold/internal/hostidfixture"
	"github.com/mimirsoft/leasehold/pkg/license"
)

func loadFixture(t *testing.T, name string, privileged bool) Source {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("../../testdata/hostid", name+".txt"))
	if err != nil {
		t.Fatal(err)
	}
	f, err := hostidfixture.Parse(data)
	if err != nil {
		t.Fatalf("parse fixture %s: %v", name, err)
	}
	f.Privileged = privileged
	return Source{FS: f, PermAddr: f.PermAddr, Getenv: f.Getenv, Arch: "amd64"}
}

func collectFixture(t *testing.T, name string, privileged bool) *Fingerprint {
	t.Helper()
	fp, err := Collect(loadFixture(t, name, privileged))
	if err != nil {
		t.Fatal(err)
	}
	return fp
}

func componentStrings(fp *Fingerprint) []string {
	var out []string
	for _, c := range fp.Components {
		out = append(out, c.Kind+"="+c.Value)
	}
	slices.Sort(out)
	return out
}

func TestCollectFixtures(t *testing.T) {
	tests := []struct {
		fixture   string
		virt      string
		container string
		// unprivileged components, and what a root (or CAP_DAC_READ_SEARCH) process adds
		unpriv, privAdds []string
		hasDMI           bool
	}{
		{
			fixture: "x86-baremetal-nvme", virt: VirtNone, hasDMI: true,
			unpriv: []string{
				"disk-serial=S4EWNX0R123456",
				"machine-id=5f2c7d6e8a9b4c0d9e1f2a3b4c5d6e7f",
				"mac=b4:96:91:aa:bb:01", "mac=b4:96:91:aa:bb:02",
				"volume-uuid=8c1e1d0a-5a3e-4a43-9a47-1f2b3c4d5e6f",
			},
			privAdds: []string{
				"smbios-uuid=4c4c4544-0042-3510-8051-b4c04f4d3633",
				"system-serial=.4B5QM63.CNFCP0012345678.", "system-serial=4B5QM63",
			},
		},
		{
			fixture: "x86-sata-lvm-luks", virt: VirtNone, hasDMI: true,
			unpriv: []string{
				"disk-serial=S3Z1NB0K654321X",
				"machine-id=a1b2c3d4e5f60718293a4b5c6d7e8f90",
				"mac=ac:1f:6b:10:20:30",
				"volume-uuid=0b5f7c2e-1d3a-4e5b-8c6d-7e8f9a0b1c2d",
			},
			privAdds: []string{"system-serial=WM19AS012345"}, // placeholder UUID and serial discarded
		},
		{
			fixture: "x86-mdraid1", virt: VirtNone, hasDMI: true,
			unpriv: []string{
				"disk-serial=WD-WCC4N1234567", "disk-serial=WD-WCC4N7654321",
				"machine-id=0f1e2d3c4b5a69788796a5b4c3d2e1f0",
				"mac=94:40:c9:00:11:22",
				"volume-uuid=3d2c1b0a-9f8e-4d7c-b6a5-f4e3d2c1b0a9",
			},
			privAdds: []string{"smbios-uuid=7a3f1c2e-9b8d-4e6f-a1b2-c3d4e5f60718"},
		},
		{
			fixture: "arm64-rpi", virt: VirtNone,
			unpriv: []string{
				"disk-serial=0X1A2B3C4D",
				"mac=dc:a6:32:01:02:03",
				"machine-id=9e8d7c6b5a4938271605f4e3d2c1b0a9",
				"system-serial=10000000A1B2C3D4",
				"volume-uuid=45b0969e-9b1a-4a2f-8d3c-1e2f3a4b5c6d",
			},
		},
		{
			fixture: "kvm-virtio-noserial", virt: VirtKVM, hasDMI: true,
			unpriv: []string{
				// no mac: libvirt's 52:54:00 prefix is locally administered
				"machine-id=c0ffee00112233445566778899aabbcc",
				"volume-uuid=e2b1c0d9-8f7e-4d6c-9b5a-4f3e2d1c0b9a",
			},
			privAdds: []string{"smbios-uuid=8a3f2b1c-4d5e-6f70-8192-a3b4c5d6e7f8"},
		},
		{
			fixture: "vmware", virt: VirtVMware, hasDMI: true,
			unpriv: []string{
				"disk-serial=6000C2912345678901234567890ABCDE",
				"mac=00:50:56:aa:bb:cc",
				"machine-id=d00dfeed0123456789abcdef01234567",
				"volume-uuid=f00dbabe-1234-4abc-8def-0123456789ab",
			},
			privAdds: []string{
				"smbios-uuid=564d1234-abcd-ef01-2345-6789abcdef01",
				"system-serial=VMWARE-56 4D 12 34 AB CD EF 01-23 45 67 89 AB CD EF 01",
			},
		},
		{
			fixture: "hyperv", virt: VirtHyperV, hasDMI: true,
			unpriv: []string{
				"mac=00:15:5d:01:02:03",
				"machine-id=ba5eba11ba5eba11ba5eba11ba5eba11",
				"volume-uuid=7c6b5a49-3827-4165-8f4e-3d2c1b0a9f8e",
			},
			privAdds: []string{
				"smbios-uuid=1d2c3b4a-5e6f-7081-92a3-b4c5d6e7f809",
				"system-serial=1234-5678-9012-3456-7890-1234-56",
			},
		},
		{
			fixture: "ec2-nitro", virt: VirtAmazon, hasDMI: true,
			unpriv: []string{
				"disk-serial=VOL0123456789ABCDEF0",
				"machine-id=ec2ec2ec2ec2ec2ec2ec2ec2ec2ec2ec",
				"volume-uuid=aa11bb22-cc33-4d44-8e55-ff6677889900",
			},
			privAdds: []string{
				"smbios-uuid=ec2f1a2b-3c4d-5e6f-7a8b-9c0d1e2f3a4b",
				"system-serial=EC2F1A2B-3C4D-5E6F-7A8B-9C0D1E2F3A4B",
			},
		},
		{
			fixture: "docker", virt: VirtNone, container: "docker", hasDMI: true,
			privAdds: []string{"smbios-uuid=4c4c4544-0042-3510-8051-b4c04f4d3633"},
		},
	}
	for _, tt := range tests {
		for _, privileged := range []bool{false, true} {
			name := tt.fixture + "/unprivileged"
			if privileged {
				name = tt.fixture + "/privileged"
			}
			t.Run(name, func(t *testing.T) {
				fp := collectFixture(t, tt.fixture, privileged)
				want := slices.Clone(tt.unpriv)
				if privileged {
					want = append(want, tt.privAdds...)
				}
				slices.Sort(want)
				if got := componentStrings(fp); !slices.Equal(got, want) {
					t.Errorf("components:\n got %q\nwant %q\nnotes: %q", got, want, fp.Notes)
				}
				if fp.Platform.Virtualization != tt.virt {
					t.Errorf("virtualization = %q, want %q", fp.Platform.Virtualization, tt.virt)
				}
				if fp.Platform.Container != tt.container {
					t.Errorf("container = %q, want %q", fp.Platform.Container, tt.container)
				}
				if want := privileged && tt.hasDMI; fp.Platform.Privileged != want {
					t.Errorf("privileged = %v, want %v", fp.Platform.Privileged, want)
				}
				for _, n := range fp.Notes {
					for _, c := range fp.Components {
						if strings.Contains(n, c.Value) {
							t.Errorf("note %q leaks a component value", n)
						}
					}
				}
			})
		}
	}
}

// testVendor is the vendor used to hash components in matching tests.
const testVendor = "acme"

// scenario returns this host's hashed components after replacing the values of the
// listed kinds (all components of that kind, or only one value if given as kind=value).
func scenario(fp *Fingerprint, replace ...string) []license.HostComponent {
	changed := &Fingerprint{}
	for _, c := range fp.Components {
		for _, r := range replace {
			if r == c.Kind || r == c.Kind+"="+c.Value {
				c.Value = "replaced-" + c.Value
			}
		}
		changed.Components = append(changed.Components, c)
	}
	return changed.Hashed(testVendor)
}

// TestMatchScenarios encodes the tables in Phase 1 design §3.5.
func TestMatchScenarios(t *testing.T) {
	const vendor = "acme"
	fp := collectFixture(t, "x86-baremetal-nvme", true)
	bound := license.HostID{Scheme: Scheme, Components: fp.Hashed(vendor)}
	bound.Policy = DefaultPolicy(bound.Components)
	if bound.Policy != (license.MatchPolicy{MinScore: 9, RequireStrong: true, AllowVirtual: true}) {
		t.Fatalf("default policy = %+v, want min 9 of 15, strong required", bound.Policy)
	}

	tests := []struct {
		name    string
		current []license.HostComponent
		score   int
		ok      bool
	}{
		{"unchanged", fp.Hashed(vendor), 15, true},
		{"NIC replaced", scenario(fp, "mac=b4:96:91:aa:bb:02"), 14, true},
		{"OS reinstalled", scenario(fp, KindMachineID, KindVolumeUUID), 12, true},
		{"boot disk replaced and reinstalled", scenario(fp, KindDiskSerial, KindMachineID, KindVolumeUUID), 9, true},
		{"motherboard replaced", scenario(fp, KindSMBIOSUUID, KindSystemSerial), 8, false},
		{"copied to another server, easy IDs spoofed", scenario(fp, KindSMBIOSUUID, KindSystemSerial, KindDiskSerial, KindVolumeUUID), 4, false},
		{"other vendor's hashes", fp.Hashed("other-vendor"), 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := Match(bound, tt.current)
			if r.Score != tt.score || r.OK != tt.ok || r.Total != 15 {
				t.Errorf("Match = score %d/%d ok=%v strong=%v, want score %d ok=%v (matched %v, missing %v)",
					r.Score, r.Total, r.OK, r.StrongMatched, tt.score, tt.ok, r.Matched, r.Missing)
			}
		})
	}
}

func TestMatchUnprivilegedAndWeak(t *testing.T) {
	const vendor = "acme"
	fp := collectFixture(t, "x86-baremetal-nvme", false)
	p := DefaultPolicy(fp.Hashed(vendor))
	if p.MinScore != 5 || !p.RequireStrong {
		t.Errorf("unprivileged bare metal policy = %+v, want min 5 of 8 with strong", p)
	}
	bound := license.HostID{Components: fp.Hashed(vendor), Policy: p}
	if r := Match(bound, scenario(fp, KindDiskSerial)); r.OK || r.Score != 5 {
		t.Errorf("disk replaced (restored from image): score %d ok=%v, want 5 and rejected for lack of a strong match", r.Score, r.OK)
	}

	weak := collectFixture(t, "kvm-virtio-noserial", false)
	if p := DefaultPolicy(weak.Hashed(vendor)); p.MinScore != 2 || p.RequireStrong {
		t.Errorf("weak KVM policy = %+v, want min 2 of 3 without strong", p)
	}
}

func TestMatchCaps(t *testing.T) {
	raid := collectFixture(t, "x86-mdraid1", false)
	bound := license.HostID{Components: raid.Hashed("acme")}
	bound.Policy = DefaultPolicy(bound.Components)
	// disk 3 (two members, capped) + machine-id 2 + volume 1 + mac 1
	r := Match(bound, scenario(raid, "disk-serial=WD-WCC4N1234567"))
	if r.Total != 7 || r.Score != 7 || !r.StrongMatched {
		t.Errorf("one RAID member replaced: score %d/%d strong=%v, want 7/7 strong", r.Score, r.Total, r.StrongMatched)
	}

	macs := []license.HostComponent{{Kind: KindMAC, Hash: "a"}, {Kind: KindMAC, Hash: "b"}, {Kind: KindMAC, Hash: "c"}, {Kind: "future-kind", Hash: "d"}}
	r = Match(license.HostID{Components: macs, Policy: license.MatchPolicy{MinScore: 1}}, macs)
	if r.Total != 2 || r.Score != 2 || r.StrongMatched {
		t.Errorf("three MACs + unknown kind: score %d/%d strong=%v, want 2/2, not strong", r.Score, r.Total, r.StrongMatched)
	}
}

func TestHash(t *testing.T) {
	// Computed independently: base64url(sha256(b"lh1\0acme\0machine-id\0<id>")[:16]).
	const id = "5f2c7d6e8a9b4c0d9e1f2a3b4c5d6e7f"
	if got := Hash("acme", KindMachineID, id); got != "siQjmYBmcTch_34nfIGdfQ" {
		t.Errorf("Hash = %s", got)
	}
	if got := Hash("other", KindMachineID, id); got != "VqUOw5dRjEKyEyiDCa1YGA" {
		t.Errorf("Hash (other vendor) = %s", got)
	}
}

func TestHashedSortedAndValid(t *testing.T) {
	fp := &Fingerprint{Components: []Component{
		{Kind: KindMAC, Value: "b4:96:91:aa:bb:02"}, {Kind: KindDiskSerial, Value: "X1"},
		{Kind: KindMAC, Value: "b4:96:91:aa:bb:01"}, {Kind: KindDiskSerial, Value: "X1"},
	}}
	got := fp.Hashed("acme")
	if len(got) != 3 || got[0].Kind != KindDiskSerial || got[1].Kind != KindMAC || got[1].Hash > got[2].Hash {
		t.Fatalf("Hashed not de-duplicated and sorted: %v", got)
	}
	// The result must be acceptable in a license.
	l := license.HostID{Scheme: Scheme, Components: got, Policy: DefaultPolicy(got)}
	lic := license.License{Binding: license.Binding{HostID: l}}
	if err := lic.Validate(); err != nil && strings.Contains(err.Error(), "hostid") {
		t.Errorf("hashed components rejected by license validation: %v", err)
	}
}

func TestNormalize(t *testing.T) {
	uuids := map[string]string{
		"4C4C4544-0042-3510-8051-B4C04F4D3633\n": "4c4c4544-0042-3510-8051-b4c04f4d3633",
		"03000200-0400-0500-0006-000700080009":   "",
		"00000000-0000-0000-0000-000000000000":   "",
		"not-a-uuid":                             "",
	}
	for in, want := range uuids {
		if got, ok := normalizeUUID(in); got != want || ok != (want != "") {
			t.Errorf("normalizeUUID(%q) = %q, %v", in, got, ok)
		}
	}
	serials := map[string]string{
		"  vmware-56 4d   12\t34 \x00": "VMWARE-56 4D 12 34",
		"To be filled by O.E.M.":       "",
		"Default string":               "",
		"XXXXXXXXXX":                   "",
		"0000000000":                   "",
		"ab1":                          "",
	}
	for in, want := range serials {
		if got, ok := normalizeSerial(in); got != want || ok != (want != "") {
			t.Errorf("normalizeSerial(%q) = %q, %v", in, got, ok)
		}
	}
	for _, generic := range []string{"QEMU_HARDDISK", "QM00001", "drive-scsi0-0-0-0", "VBOX_HARDDISK"} {
		if _, ok := normalizeDiskSerial(generic); ok {
			t.Errorf("normalizeDiskSerial(%q) accepted a generic virtual disk serial", generic)
		}
	}
	for in, ok := range map[string]bool{"5F2C7D6E8A9B4C0D9E1F2A3B4C5D6E7F": true, "00000000000000000000000000000000": false, "uninitialized": false} {
		if _, got := normalizeMachineID(in); got != ok {
			t.Errorf("normalizeMachineID(%q) ok = %v", in, got)
		}
	}
	macs := map[string]bool{
		"b4:96:91:aa:bb:01": true,
		"02:42:ac:11:00:02": false, // locally administered (docker)
		"0a:1b:2c:3d:4e:5f": false, // locally administered (AWS ENA)
		"01:00:5e:00:00:01": false, // multicast
		"00:00:00:00:00:00": false,
	}
	for in, ok := range macs {
		hw, _ := net.ParseMAC(in)
		if _, got := normalizeMAC(hw); got != ok {
			t.Errorf("normalizeMAC(%s) ok = %v", in, got)
		}
	}
}

func TestClassifyVirt(t *testing.T) {
	tests := []struct {
		vendor, product, board, hyper string
		cpuFlag                       bool
		want                          string
	}{
		{"Amazon EC2", "m6i.metal", "Amazon EC2", "", false, VirtNone},
		{"Amazon EC2", "c7g.metal-48xl", "Amazon EC2", "", false, VirtNone},
		{"Amazon EC2", "t3.micro", "", "", true, VirtAmazon},
		{"Microsoft Corporation", "Surface Laptop 5", "", "", false, VirtNone},
		{"Microsoft Corporation", "Virtual Machine", "", "", true, VirtHyperV},
		{"Xen", "HVM domU", "", "xen", true, VirtXen},
		{"innotek GmbH", "VirtualBox", "", "", true, VirtVirtualBox},
		{"Google", "Google Compute Engine", "", "", true, VirtGoogle},
		{"OpenStack Foundation", "OpenStack Nova", "", "", true, VirtOpenStack},
		{"Nutanix", "AHV", "", "", true, VirtNutanix},
		{"Dell Inc.", "PowerEdge R650", "", "", true, VirtOther},
		{"Dell Inc.", "PowerEdge R650", "", "", false, VirtNone},
	}
	for _, tt := range tests {
		if got := classifyVirt(tt.vendor, tt.product, tt.board, tt.hyper, tt.cpuFlag); got != tt.want {
			t.Errorf("classifyVirt(%q, %q) = %q, want %q", tt.vendor, tt.product, got, tt.want)
		}
	}
}

func TestParseMountinfo(t *testing.T) {
	data := "garbage line\n" +
		"36 35 98:0 /mnt1 /mnt/my\\040disk rw,noatime master:1 shared:2 - ext3 /dev/root rw\n" +
		"1 0 259:2 / / rw - ext4 /dev/nvme0n1p2 rw\n" +
		"99 1 0:50 / / rw - overlay overlay rw\n"
	mounts := parseMountinfo(data)
	if len(mounts) != 3 || mounts[0].mountPoint != "/mnt/my disk" || mounts[0].fsType != "ext3" {
		t.Fatalf("parseMountinfo = %+v", mounts)
	}
	root, ok := rootMount(mounts)
	if !ok || root.fsType != "overlay" {
		t.Errorf("rootMount should pick the last (visible) mount at /, got %+v", root)
	}
}

// TestCollectLive runs the real collector against the machine running the tests (in
// CI, the dev container), to catch problems with os.DirFS and the ioctl.
func TestCollectLive(t *testing.T) {
	fp, err := Collect(System())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat("/.dockerenv"); err == nil && fp.Platform.Container == "" {
		t.Errorf("running in Docker but container not detected")
	}
	t.Logf("live: platform %+v, kinds %v, notes %q", fp.Platform, fp.Kinds(), fp.Notes)
}

func FuzzParseMountinfo(f *testing.F) {
	f.Add("1 0 259:2 / / rw shared:1 - ext4 /dev/nvme0n1p2 rw\n")
	f.Add("36 35 98:0 /mnt1 /mnt\\0402 rw - ext3 /dev/root rw")
	f.Fuzz(func(_ *testing.T, data string) {
		for _, m := range parseMountinfo(data) {
			_ = unescapeMount(m.mountPoint)
		}
	})
}
