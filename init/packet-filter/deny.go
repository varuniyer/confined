package packetfilter

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"syscall"
)

// denyProgram drops each packet of a cgroup to one of the addresses, apart from TCP and UDP to port 53, under
// which some clouds answer DNS. The packet of a cgroup_skb program starts at its IP header.
func denyProgram(addresses []netip.Addr) []byte {
	program := newAssembler()
	program.start()
	// The verifier refuses an instruction that no path reaches, so the program holds the code of a family only
	// where an address is of it.
	ipv4, ipv6 := slices.ContainsFunc(addresses, netip.Addr.Is4), slices.ContainsFunc(addresses, netip.Addr.Is6)
	drop := dropLabel(malformed)
	if ipv4 {
		program.jumpTo("ipv4", jumpEqualImmediate, r2, 0, etherTypeIPv4)
	}
	if ipv6 {
		program.jumpTo("ipv6", jumpEqualImmediate, r2, 0, etherTypeIPv6)
	}
	program.jumpTo("pass", jump, 0, 0, 0)

	if ipv4 {
		// The stack holds the IP header from -40 and the ports at -48.
		program.label("ipv4")
		program.loadBytes(0, -40, 20)
		program.emit(loadWord, r7, r10, -24, 0)
		for _, address := range addresses {
			if address.Is4() {
				bytes := address.As4()
				program.jumpTo("ipv4-match", jumpEqualWordImmediate, r7, 0, int32(binary.NativeEndian.Uint32(bytes[:])))
			}
		}
		program.jumpTo("pass", jump, 0, 0, 0)
		program.label("ipv4-match")
		// A header with options and a fragment are other than a DNS query.
		program.emit(loadByte, r2, r10, -40, 0)
		program.jumpTo(drop, jumpNotEqualImmediate, r2, 0, 0x45)
		program.emit(loadHalf, r2, r10, -34, 0)
		program.emit(toBigEndian, r2, 0, 0, 16)
		program.emit(andImmediate, r2, 0, 0, 0x3fff)
		program.jumpTo(drop, jumpNotEqualImmediate, r2, 0, 0)
		program.emit(loadByte, r8, r10, -31, 0)
		program.loadBytes(20, -48, 4)
		program.jumpTo("ports", jump, 0, 0, 0)
	}
	if ipv6 {
		program.label("ipv6")
		program.loadBytes(0, -40, 40)
		for index, address := range addresses {
			if address.Is4() {
				continue
			}
			bytes, next := address.As16(), fmt.Sprint("after-", index)
			// The destination takes the header's last 16 bytes.
			for word := range 4 {
				program.emit(loadWord, r2, r10, int16(-16+4*word), 0)
				program.constant(r3, uint64(binary.NativeEndian.Uint32(bytes[4*word:])))
				program.jumpTo(next, jumpNotEqual, r2, r3, 0)
			}
			program.jumpTo("ipv6-match", jump, 0, 0, 0)
			program.label(next)
		}
		program.jumpTo("pass", jump, 0, 0, 0)
		program.label("ipv6-match")
		// An extension header in place of the transport's number drops the packet.
		program.emit(loadByte, r8, r10, -34, 0)
		program.loadBytes(40, -48, 4)
	}

	if ipv4 || ipv6 {
		program.label("ports")
		program.jumpTo("port", jumpEqualImmediate, r8, 0, syscall.IPPROTO_TCP)
		program.jumpTo(drop, jumpNotEqualImmediate, r8, 0, syscall.IPPROTO_UDP)
		program.label("port")
		program.emit(loadHalf, r2, r10, -46, 0)
		program.emit(toBigEndian, r2, 0, 0, 16)
		program.jumpTo(drop, jumpNotEqualImmediate, r2, 0, 53)
		program.jumpTo("pass", jump, 0, 0, 0)
		program.label(drop)
		program.emit(moveImmediate, r0, 0, 0, 0)
		program.emit(exit, 0, 0, 0, 0)
	}
	// A cgroup program answers 1 to pass a packet and 0 to drop it.
	program.label("pass")
	program.emit(moveImmediate, r0, 0, 0, 1)
	program.emit(exit, 0, 0, 0, 0)
	return program.assemble()
}

// Deny attaches denyProgram of the addresses to the cgroup, in place of an earlier one. The cgroup holds the
// program until it is removed.
func Deny(cgroup string, addresses []netip.Addr) error {
	loaded, err := load(cgroupSKBProgram, denyProgram(addresses), 0)
	if err != nil {
		return fmt.Errorf("loading the program: %w", err)
	}
	defer syscall.Close(loaded)
	directory, err := syscall.Open(cgroup, syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("%s: %w", cgroup, err)
	}
	defer syscall.Close(directory)
	// The members are the target, the program, and BPF_CGROUP_INET_EGRESS (1), and no flag.
	attributes := make([]byte, 16)
	binary.NativeEndian.PutUint32(attributes, uint32(directory))
	binary.NativeEndian.PutUint32(attributes[4:], uint32(loaded))
	binary.NativeEndian.PutUint32(attributes[8:], 1)
	if _, err := callBPF(attachProgram, attributes); err != nil {
		return fmt.Errorf("attaching to %s: %w", cgroup, err)
	}
	return nil
}
