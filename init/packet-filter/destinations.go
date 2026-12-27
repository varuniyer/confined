package packetfilter

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sync"
	"syscall"
)

// A Destination permits TCP or UDP, by its IP protocol number, to a port of each address of a prefix, or to
// every port with AnyPort, which leaves Port unset.
type Destination struct {
	Protocol uint8
	Prefix   netip.Prefix
	Port     uint16
	AnyPort  bool
}

// DestinationFilter holds the maps and links of the programs that limit the addresses that a cgroup's processes
// connect and send to. A cgroup that Set names is limited, and every other cgroup is unlimited.
type DestinationFilter struct {
	limited, permitted int
	links              []int
	lock               sync.Mutex
	held               map[string]map[string]bool
}

// These are BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_MAP_TYPE_LPM_TRIE, and BPF_F_NO_PREALLOC, which the kernel
// requires of that map.
const socketAddressProgram, prefixMap, noPreallocation = 18, 11, 1

// A key holds its prefix length, the cgroup's ID, a word of protocol, family, and port, and 16 bytes of address.
// The prefix length counts the bits after it, of which the 96 ahead of the address always match.
const destinationKeySize, bitsAheadOfAddress = 32, 96

func destinationKey(cgroupID uint64, destination Destination) []byte {
	address, family := destination.Prefix.Addr(), uint32(6)
	if address.Is4() {
		family = 4
	}
	port := destination.Port
	if destination.AnyPort {
		// The program looks the port 0 up after the call's own port.
		port = 0
	}
	key := binary.NativeEndian.AppendUint32(nil, uint32(bitsAheadOfAddress+destination.Prefix.Bits()))
	key = binary.NativeEndian.AppendUint64(key, cgroupID)
	key = binary.NativeEndian.AppendUint32(key, uint32(destination.Protocol)|family<<8|uint32(port)<<16)
	return append(append(key, address.AsSlice()...), make([]byte, destinationKeySize-len(key)-address.BitLen()/8)...)
}

// AttachDestinations attaches the programs to the cgroup, which covers every cgroup below it, for as long as
// the process runs. It fails where the kernel cannot enforce a list.
func AttachDestinations(cgroup string) (*DestinationFilter, error) {
	filter := &DestinationFilter{held: map[string]map[string]bool{}}
	var err error
	if filter.limited, err = newMap(hashMap, 8, 4, 4096, 0); err != nil {
		return nil, fmt.Errorf("creating a map: %w", err)
	}
	if filter.permitted, err = newMap(prefixMap, destinationKeySize, 4, 1<<16, noPreallocation); err != nil {
		return nil, fmt.Errorf("creating a map: %w", err)
	}
	directory, err := syscall.Open(cgroup, syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", cgroup, err)
	}
	defer syscall.Close(directory)
	// The attach types are BPF_CGROUP_INET4_CONNECT, 10, INET6_CONNECT, 11, UDP4_SENDMSG, 14, UDP6_SENDMSG,
	// 15, and INET_EGRESS, 1.
	for _, program := range []struct {
		programClass, attachType int
		instructions             []byte
	}{
		{socketAddressProgram, 10, filter.program(4)},
		{socketAddressProgram, 11, filter.program(6)},
		{socketAddressProgram, 14, filter.program(4)},
		{socketAddressProgram, 15, filter.program(6)},
		{cgroupSKBProgram, 1, sourceRouteProgram()},
	} {
		loaded, err := load(program.programClass, program.instructions, program.attachType)
		if err != nil {
			return nil, fmt.Errorf("loading the program of attach type %d: %w", program.attachType, err)
		}
		descriptor, err := link(loaded, directory, program.attachType)
		syscall.Close(loaded)
		if err != nil {
			return nil, fmt.Errorf("attaching the program of attach type %d to %s: %w", program.attachType, cgroup, err)
		}
		filter.links = append(filter.links, descriptor)
	}
	return filter, nil
}

// Set limits the cgroup to the destinations, in place of what an earlier call with the same name set, for
// this cgroup or an earlier one under the name.
func (filter *DestinationFilter) Set(name string, cgroupID uint64, destinations []Destination) error {
	filter.lock.Lock()
	defer filter.lock.Unlock()
	earlier := filter.held[name]
	held := map[string]bool{}
	// A cgroup outside the limited map is unlimited, so its entry there precedes its keys.
	if err := onEntry(updateEntry, filter.limited, binary.NativeEndian.AppendUint64(nil, cgroupID), make([]byte, 4)); err != nil {
		return fmt.Errorf("limiting the cgroup: %w", err)
	}
	// A later call removes a key again only while the key stays held, which lasts until its removal succeeds.
	defer func() { filter.held[name] = held }()
	for key := range earlier {
		held[key] = true
	}
	wanted := map[string]bool{}
	for _, destination := range destinations {
		key := destinationKey(cgroupID, destination)
		if err := onEntry(updateEntry, filter.permitted, key, make([]byte, 4)); err != nil {
			return fmt.Errorf("allowing %s port %d: %w", destination.Prefix, destination.Port, err)
		}
		wanted[string(key)], held[string(key)] = true, true
	}
	for key := range earlier {
		if !wanted[key] {
			if err := remove(filter.permitted, []byte(key)); err != nil {
				return fmt.Errorf("removing a destination: %w", err)
			}
			delete(held, key)
		}
	}
	return nil
}

// program answers 1, which permits the call, for a task of a cgroup that the limited map lacks, and for an
// address that the permitted map holds for the task's cgroup. A refused call fails with EPERM. An IPv6 socket's
// IPv4-mapped address is judged as its IPv4 address.
func (filter *DestinationFilter) program(family int) []byte {
	const orImmediate = 0x47
	program := newAssembler()
	program.emit(move, r6, r1, 0, 0)
	// The helper 80 is bpf_get_current_cgroup_id.
	program.emit(call, 0, 0, 0, 80)
	program.emit(storeDouble, r10, r0, -48, 0)
	program.lookupAt(filter.limited, -48)
	program.jumpTo("permit", jumpEqualImmediate, r0, 0, 0)

	program.emit(loadDouble, r2, r10, -48, 0)
	program.emit(storeDouble, r10, r2, -32, 0)
	for offset := int16(-20); offset < -4; offset += 4 {
		program.emit(storeWordImmediate, r10, 0, offset, 0)
	}
	// The offsets 36 and 24 are those of the protocol and user_port of struct bpf_sock_addr.
	program.emit(loadWord, r7, r6, 36, 0)
	program.emit(loadHalf, r2, r6, 24, 0)
	program.emit(toBigEndian, r2, 0, 0, 16)
	program.emit(0x67, r2, 0, 0, 16)
	program.emit(0x4f, r7, r2, 0, 0)
	if family == 6 {
		// The offset 8 is that of struct bpf_sock_addr's user_ip6.
		for word := range int16(4) {
			program.emit(loadWord, r2+int(word), r6, 8+4*word, 0)
		}
		program.jumpTo("ipv6", jumpNotEqualImmediate, r2, 0, 0)
		program.jumpTo("ipv6", jumpNotEqualImmediate, r3, 0, 0)
		// This is the third word of an IPv4-mapped address.
		program.constant(r0, uint64(binary.NativeEndian.Uint32([]byte{0, 0, 0xff, 0xff})))
		program.jumpTo("ipv6", jumpNotEqual, r4, r0, 0)
		program.emit(storeWord, r10, r5, -20, 0)
		program.jumpTo("ipv4", jump, 0, 0, 0)
		program.label("ipv6")
		for word := range int16(4) {
			program.emit(storeWord, r10, r2+int(word), -20+4*word, 0)
		}
		program.emit(orImmediate, r7, 0, 0, 6<<8)
		program.emit(storeWordImmediate, r10, 0, -36, bitsAheadOfAddress+128)
		program.jumpTo("lookup", jump, 0, 0, 0)
	} else {
		// The offset 4 is that of user_ip4.
		program.emit(loadWord, r2, r6, 4, 0)
		program.emit(storeWord, r10, r2, -20, 0)
	}
	program.label("ipv4")
	program.emit(orImmediate, r7, 0, 0, 4<<8)
	program.emit(storeWordImmediate, r10, 0, -36, bitsAheadOfAddress+32)
	program.label("lookup")
	program.emit(storeWord, r10, r7, -24, 0)
	program.lookupAt(filter.permitted, -36)
	program.jumpTo("permit", jumpNotEqualImmediate, r0, 0, 0)
	// An entry of every port holds 0 in the key's port, the half word after the protocol and family.
	program.emit(storeHalfImmediate, r10, 0, -22, 0)
	program.lookupAt(filter.permitted, -36)
	program.jumpTo("permit", jumpNotEqualImmediate, r0, 0, 0)
	program.emit(moveImmediate, r0, 0, 0, 0)
	program.emit(exit, 0, 0, 0, 0)
	program.label("permit")
	program.emit(moveImmediate, r0, 0, 0, 1)
	program.emit(exit, 0, 0, 0, 0)
	return program.assemble()
}

// sourceRouteProgram drops each packet that a source route would carry past its checked destination: IPv4
// with options over TCP or UDP, and IPv6 with a routing header. A process without CAP_NET_RAW can set both.
// An IPv6 extension header ahead of a routing header takes that capability.
func sourceRouteProgram() []byte {
	program := newAssembler()
	program.start()
	program.jumpTo("ipv4", jumpEqualImmediate, r2, 0, etherTypeIPv4)
	program.jumpTo("pass", jumpNotEqualImmediate, r2, 0, etherTypeIPv6)
	program.loadBytes(0, -40, 40)
	program.emit(loadByte, r2, r10, -34, 0)
	// The next header 43 is a routing header.
	program.jumpTo(dropLabel(malformed), jumpEqualImmediate, r2, 0, 43)
	program.jumpTo("pass", jump, 0, 0, 0)
	program.label("ipv4")
	program.loadBytes(0, -40, 20)
	program.emit(loadByte, r2, r10, -40, 0)
	program.jumpTo("pass", jumpEqualImmediate, r2, 0, 0x45)
	program.emit(loadByte, r2, r10, -31, 0)
	program.jumpTo(dropLabel(malformed), jumpEqualImmediate, r2, 0, syscall.IPPROTO_TCP)
	program.jumpTo(dropLabel(malformed), jumpEqualImmediate, r2, 0, syscall.IPPROTO_UDP)
	program.label("pass")
	program.emit(moveImmediate, r0, 0, 0, 1)
	program.emit(exit, 0, 0, 0, 0)
	program.label(dropLabel(malformed))
	program.emit(moveImmediate, r0, 0, 0, 0)
	program.emit(exit, 0, 0, 0, 0)
	return program.assemble()
}
