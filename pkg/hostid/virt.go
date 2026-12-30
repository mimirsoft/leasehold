// SPDX-License-Identifier: Apache-2.0

package hostid

import (
	"slices"
	"strings"
)

// detectVirt identifies the hypervisor from world-readable DMI strings, the Xen
// hypervisor node, and the x86 "hypervisor" CPU flag (Phase 1 design §6.1).
func (c *collector) detectVirt() string {
	const dir = "sys/class/dmi/id/"
	vendor, _ := c.read(dir + "sys_vendor")
	product, _ := c.read(dir + "product_name")
	board, _ := c.read(dir + "board_vendor")
	hyper, _ := c.read("sys/hypervisor/type")
	cpuinfo, _ := c.read("proc/cpuinfo")
	return classifyVirt(vendor, product, board, hyper, cpuHasHypervisorFlag(cpuinfo))
}

func classifyVirt(vendor, product, boardVendor, hypervisorType string, cpuFlag bool) string {
	has := func(s, sub string) bool { return strings.Contains(strings.ToLower(s), strings.ToLower(sub)) }
	switch {
	case has(vendor, "VMware") || has(product, "VMware"):
		return VirtVMware
	case has(vendor, "QEMU") || has(product, "KVM") || has(product, "QEMU"):
		return VirtKVM
	case vendor == "Microsoft Corporation" && product == "Virtual Machine":
		return VirtHyperV
	case has(vendor, "Xen") || hypervisorType == "xen":
		return VirtXen
	case has(vendor, "innotek") || product == "VirtualBox":
		return VirtVirtualBox
	case has(vendor, "Parallels"):
		return VirtParallels
	case vendor == "Amazon EC2" || boardVendor == "Amazon EC2":
		if strings.HasSuffix(product, ".metal") || strings.Contains(product, ".metal-") {
			return VirtNone // bare-metal EC2 instances run directly on hardware
		}
		return VirtAmazon
	case vendor == "Google" && has(product, "Compute Engine"):
		return VirtGoogle
	case has(product, "OpenStack"):
		return VirtOpenStack
	case has(vendor, "Nutanix") || has(product, "AHV"):
		return VirtNutanix
	case cpuFlag:
		return VirtOther
	default:
		return VirtNone
	}
}

func cpuHasHypervisorFlag(cpuinfo string) bool {
	for _, line := range strings.Split(cpuinfo, "\n") {
		if name, flags, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(name) == "flags" {
			return slices.Contains(strings.Fields(flags), "hypervisor")
		}
	}
	return false
}

// detectContainer reports the container runtime, if any (Phase 1 design §6.2).
func (c *collector) detectContainer() string {
	switch {
	case c.exists(".dockerenv"):
		return "docker"
	case c.exists("run/.containerenv"):
		return "podman"
	case c.src.Getenv != nil && c.src.Getenv("KUBERNETES_SERVICE_HOST") != "":
		return "kubernetes"
	}
	cgroup, _ := c.read("proc/1/cgroup")
	for _, rt := range []struct{ marker, name string }{
		{"kubepods", "kubernetes"}, {"docker", "docker"}, {"libpod", "podman"},
		{"lxc", "lxc"}, {"containerd", "containerd"},
	} {
		if strings.Contains(cgroup, rt.marker) {
			return rt.name
		}
	}
	return ""
}
