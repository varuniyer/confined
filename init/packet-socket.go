package main

import (
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

// packetListenPort returns the port of the listen entry packet:ipv4:udp:<port>, which is from 1 to 65535.
func packetListenPort(entry string) (uint16, bool) {
	text, found := strings.CutPrefix(entry, "packet:ipv4:udp:")
	port, err := strconv.ParseUint(text, 10, 16)
	return uint16(port), found && err == nil && port != 0
}

// holdsPacketSocket reports whether listen passes the service a packet socket.
func (configuredService service) holdsPacketSocket() bool {
	return slices.ContainsFunc(configuredService.Listen, func(entry string) bool {
		_, isPacket := packetListenPort(entry)
		return isPacket
	})
}

// udpPacketSocket returns a packet socket that carries IPv4 packets without their link-layer headers and receives
// only the UDP datagrams to the port. Its protocol is 0, under which it receives nothing, so the filter judges
// every packet from the bind on. The service's bind names the interface and the protocol.
func udpPacketSocket(port uint16) (*os.File, error) {
	socket, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(socket), "packet socket")
	// The filter reads a packet from its IP header and holds whatever protocol a bind names. It passes an IPv4
	// UDP datagram to the port whole, its first fragment alone, and drops every other packet. The package names
	// jumpEqual and returnValue alone, so the codes of the half-word, byte, and indexed loads stand as numbers.
	filter := []syscall.SockFilter{
		{Code: 0x28, K: 0xfffff000},
		{Code: jumpEqual, Jf: 8, K: syscall.ETH_P_IP},
		{Code: 0x30, K: 9},
		{Code: jumpEqual, Jf: 6, K: syscall.IPPROTO_UDP},
		{Code: 0x28, K: 6},
		{Code: 0x45, Jt: 4, K: 0x1fff},
		{Code: 0xb1, K: 0},
		{Code: 0x48, K: 2},
		{Code: jumpEqual, Jf: 1, K: uint32(port)},
		{Code: returnValue, K: 0xffffffff},
		{Code: returnValue, K: 0},
	}
	program := syscall.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if _, _, errno := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(socket), syscall.SOL_SOCKET, syscall.SO_ATTACH_FILTER, uintptr(unsafe.Pointer(&program)), unsafe.Sizeof(program), 0); errno != 0 {
		file.Close()
		return nil, fmt.Errorf("attaching the filter: %w", errno)
	}
	// Under SO_LOCK_FILTER (44) the kernel refuses to detach the filter, to attach another, and to unlock it.
	if err := syscall.SetsockoptInt(socket, syscall.SOL_SOCKET, 44, 1); err != nil {
		file.Close()
		return nil, fmt.Errorf("locking the filter: %w", err)
	}
	return file, nil
}
