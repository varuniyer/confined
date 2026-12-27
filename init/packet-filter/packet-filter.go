// Package packetfilter attaches eBPF programs that filter the machine's packets: an inbound port
// allowlist with per-source limits and source lists, and a list of the cgroups that may reach each restricted address.
package packetfilter

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"syscall"
)

// A TCPLimit allows each source OpenConnections connections at once to a TCP port.
type TCPLimit struct {
	Port, OpenConnections int
}

// A Rate allows each source PerSecond connection requests a second to the limited ports, after Burst at once.
type Rate struct {
	PerSecond, Burst int
}

// A TCPSourceList lets only the sources within its IPv4 prefixes send segments to a TCP port.
type TCPSourceList struct {
	Port    int
	Sources []netip.Prefix
}

// Rules: ephemeral ports take UDP datagrams from any source. A source over a connection limit starts none on a limited
// port for BlockSeconds. Only the cgroups that Allow names send packets to the restricted addresses.
type Rules struct {
	TCPPorts, UDPPorts                        []int
	LowestEphemeralPort, HighestEphemeralPort int
	TCPLimits                                 []TCPLimit
	Rate                                      *Rate
	TCPSources                                []TCPSourceList
	BlockSeconds                              int
	RestrictedAddresses                       []netip.Addr
}

// A Filter holds the descriptors of the attached programs' maps and links, and the cgroup that it allows
// for each name. The programs stay attached while the process that attached them holds the links open.
type Filter struct {
	state         maps
	links         []int
	allowedLock   sync.Mutex
	allowedByName map[string]uint64
}

// newMaps creates the empty maps that the programs share.
func newMaps() (maps, error) {
	var state maps
	for _, table := range []struct {
		descriptor                                *int
		mapLayout, keySize, valueSize, entryLimit int
	}{
		{&state.blocked, lruHashMap, 4, 8, 65536},
		{&state.rate, lruHashMap, 4, 8, 65536},
		{&state.open, lruHashMap, 8, 8, 65536},
		{&state.drops, arrayMap, 4, dropValueSize, len(reasons)},
		// An allowed key is a cgroup's ID, a restricted address, and four bytes of 0.
		{&state.allowed, hashMap, 16, 4, 4096},
		// A source key is a prefix length, a port, and an IPv4 address.
		{&state.sources, prefixMap, 12, 4, 65536},
	} {
		flags := 0
		if table.mapLayout == prefixMap {
			flags = noPreallocation
		}
		descriptor, err := newMap(table.mapLayout, table.keySize, table.valueSize, table.entryLimit, flags)
		if err != nil {
			return maps{}, fmt.Errorf("creating a map: %w", err)
		}
		*table.descriptor = descriptor
	}
	return state, nil
}

// listSources puts each prefix of each list into the sources map. The port's 32 bits all count in a match.
func (state maps) listSources(lists []TCPSourceList) error {
	for _, list := range lists {
		for _, prefix := range list.Sources {
			key := binary.NativeEndian.AppendUint32(nil, uint32(32+prefix.Bits()))
			key = binary.NativeEndian.AppendUint32(key, uint32(list.Port))
			address := prefix.Addr().As4()
			if err := onEntry(updateEntry, state.sources, append(key, address[:]...), make([]byte, 4)); err != nil {
				return fmt.Errorf("listing the source %s of port %d: %w", prefix, list.Port, err)
			}
		}
	}
	return nil
}

// Attach loads the programs and attaches the packet programs to each interface's index and the counting
// program to the cgroup, which covers the sockets of every cgroup below it.
func Attach(rules Rules, cgroup string, interfaces []int) (*Filter, error) {
	state, err := newMaps()
	if err != nil {
		return nil, err
	}
	// The lists fill before a program reads them.
	if err := state.listSources(rules.TCPSources); err != nil {
		return nil, err
	}
	filter := &Filter{state: state, allowedByName: map[string]uint64{}}
	attach := func(programClass int, instructions []byte, attachPoint int, targets ...int) error {
		loaded, err := load(programClass, instructions, 0)
		if err != nil {
			return fmt.Errorf("loading the program of attach point %d: %w", attachPoint, err)
		}
		// Each link holds its program.
		defer syscall.Close(loaded)
		for _, target := range targets {
			descriptor, err := link(loaded, target, attachPoint)
			if err != nil {
				return fmt.Errorf("attaching the program of attach point %d to %d: %w", attachPoint, target, err)
			}
			filter.links = append(filter.links, descriptor)
		}
		return nil
	}
	directory, err := syscall.Open(cgroup, syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", cgroup, err)
	}
	defer syscall.Close(directory)
	// The counting program comes first, so every connection that the ingress program allows is counted.
	// The kernel's own segments come from the cgroup whose ID reads 0.
	var kernelCgroup uint64
	// The literals are BPF_PROG_TYPE_SOCK_OPS (13) at BPF_CGROUP_SOCK_OPS (3), and BPF_PROG_TYPE_SCHED_CLS
	// (3) at BPF_TCX_INGRESS (46) and BPF_TCX_EGRESS (47).
	if err := attach(13, countProgram(rules, filter.state), 3, directory); err != nil {
		return nil, err
	}
	if err := attach(3, ingressProgram(rules, filter.state), 46, interfaces...); err != nil {
		return nil, err
	}
	if err := attach(3, egressProgram(rules, filter.state, &kernelCgroup), 47, interfaces...); err != nil {
		return nil, err
	}
	return filter, nil
}

// Allow lets the cgroup of an ID send packets to the addresses, in place of the cgroup that an earlier
// call with the same name allowed, which a cgroup made anew under one path needs.
func (filter *Filter) Allow(name string, cgroupID uint64, addresses []netip.Addr) error {
	filter.allowedLock.Lock()
	defer filter.allowedLock.Unlock()
	earlier, known := filter.allowedByName[name]
	for _, address := range addresses {
		bytes := address.As4()
		key := func(cgroupID uint64) []byte {
			return append(append(binary.NativeEndian.AppendUint64(nil, cgroupID), bytes[:]...), 0, 0, 0, 0)
		}
		if err := onEntry(updateEntry, filter.state.allowed, key(cgroupID), make([]byte, 4)); err != nil {
			return err
		}
		if known && earlier != cgroupID {
			if err := remove(filter.state.allowed, key(earlier)); err != nil {
				return err
			}
		}
	}
	filter.allowedByName[name] = cgroupID
	return nil
}

// Drop counts the packets that the programs dropped for one reason, with the last one's address, which is
// its source inbound and its destination outbound, its destination port and its sender's cgroup where the programs read them.
type Drop struct {
	Reason   string
	Count    uint64
	Address  netip.Addr
	Port     *int
	CgroupID *uint64
}

// Drops returns the reasons for which the programs have dropped a packet since Attach.
func (filter *Filter) Drops() ([]Drop, error) {
	var drops []Drop
	for index, reason := range reasons {
		key, value := binary.NativeEndian.AppendUint32(nil, uint32(index)), make([]byte, dropValueSize)
		if err := onEntry(lookupEntry, filter.state.drops, key, value); err != nil {
			return nil, err
		}
		if count := binary.NativeEndian.Uint64(value); count > 0 {
			drop := Drop{reason, count, netip.AddrFrom4([4]byte(value[8:12])), nil, nil}
			// The outbound program alone reads a sender's cgroup, for a restricted address.
			if index == restrictedAddress {
				cgroupID := binary.NativeEndian.Uint64(value[16:])
				drop.CgroupID = &cgroupID
			}
			if slices.Contains(portReasons, index) {
				port := int(binary.NativeEndian.Uint32(value[12:]))
				drop.Port = &port
			}
			drops = append(drops, drop)
		}
	}
	return drops, nil
}
