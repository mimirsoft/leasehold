// SPDX-License-Identifier: Apache-2.0

//go:build linux

package hostid

import (
	"fmt"
	"net"
	"syscall"
	"unsafe"
)

// From linux/sockios.h and linux/ethtool.h; these values are part of the stable ABI.
const (
	siocEthtool      = 0x8946
	ethtoolGPermAddr = 0x00000020
)

// ethtoolPermAddr mirrors struct ethtool_perm_addr with room for MAX_ADDR_LEN bytes.
type ethtoolPermAddr struct {
	cmd  uint32
	size uint32
	data [32]byte
}

// ifreqData mirrors struct ifreq with the ifr_data union member: a 16-byte name followed
// by a 24-byte union on 64-bit Linux.
type ifreqData struct {
	name [syscall.IFNAMSIZ]byte
	data unsafe.Pointer
	_    [24 - unsafe.Sizeof(uintptr(0))]byte
}

// permAddr asks the driver for the interface's permanent (factory) MAC address. Unlike
// /sys/class/net/<if>/address, it's unaffected by bonding or `ip link set address`.
// The ioctl needs no privileges.
func permAddr(ifname string) (net.HardwareAddr, error) {
	if len(ifname) >= syscall.IFNAMSIZ {
		return nil, fmt.Errorf("interface name %q too long", ifname)
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(fd) //nolint:errcheck // nothing useful to do on close failure

	pa := ethtoolPermAddr{cmd: ethtoolGPermAddr, size: uint32(len(ethtoolPermAddr{}.data))}
	var ifr ifreqData
	copy(ifr.name[:], ifname)
	ifr.data = unsafe.Pointer(&pa) //nolint:gosec // required by the SIOCETHTOOL ioctl ABI
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), siocEthtool,
		uintptr(unsafe.Pointer(&ifr))) //nolint:gosec // required by the ioctl ABI
	if errno != 0 {
		return nil, errno
	}
	if pa.size > uint32(len(pa.data)) {
		return nil, fmt.Errorf("permanent address too long (%d bytes)", pa.size)
	}
	return net.HardwareAddr(append([]byte(nil), pa.data[:pa.size]...)), nil
}
