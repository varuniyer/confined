package packetfilter

import (
	"encoding/binary"
	"fmt"
	"time"
)

// The programs answer a packet with TCX_PASS or TCX_DROP.
const passPacket, dropPacket = 0, 2

// The protocol member of struct __sk_buff holds the frame's EtherType in network byte order.
var etherTypeIPv4, etherTypeIPv6, etherTypeARP = inNetworkOrder(0x0800), inNetworkOrder(0x86dd), inNetworkOrder(0x0806)

func inNetworkOrder(value uint16) int32 {
	var bytes [2]byte
	binary.BigEndian.PutUint16(bytes[:], value)
	return int32(binary.NativeEndian.Uint16(bytes[:]))
}

// The index of a reason is its key in the drops map.
var reasons = []string{
	"packets of a protocol other than IPv4 and ARP",
	"malformed packets",
	"IPv4 packets with options",
	"packets of an IP protocol other than TCP, UDP, and ICMP",
	"connection requests to a closed TCP port",
	"datagrams to a closed UDP port",
	"connection requests of a blocked source",
	"connection requests past the limit of open connections",
	"connection requests past the rate limit",
	"packets to a restricted address",
	"TCP segments from a source outside the port's list",
}

const (
	otherEtherType = iota
	malformed
	withOptions
	otherProtocol
	closedTCPPort
	closedUDPPort
	blockedSource
	connectionLimit
	rateLimit
	restrictedAddress
	unlistedSource
)

// The inbound program reads a packet's port before it drops for one of these reasons.
var portReasons = []int{closedTCPPort, closedUDPPort, blockedSource, connectionLimit, rateLimit, unlistedSource}

// Drops reads a value of this size at the offsets that dropTargets writes.
const dropValueSize = 24

type maps struct {
	blocked, rate, open, drops, allowed, sources int
}

// dropLabel is the label of the code that drops a packet for the reason.
func dropLabel(reason int) string {
	return fmt.Sprint("drop-", reason)
}

// dropTargets defines the label of each reason. The code at a label reads the address in r7, the port in
// r8, and the cgroup in r9.
func (program *assembler) dropTargets(drops int, used ...int) {
	for _, reason := range used {
		program.label(dropLabel(reason))
		program.emit(storeWordImmediate, r10, 0, -4, int32(reason))
		program.jumpTo("record", jump, 0, 0, 0)
	}
	program.label("record")
	program.lookupAt(drops, -4)
	program.jumpTo("dropped", jumpEqualImmediate, r0, 0, 0)
	program.emit(moveImmediate, r1, 0, 0, 1)
	program.emit(atomicAddDouble, r0, r1, 0, 0)
	program.emit(storeWord, r0, r7, 8, 0)
	program.emit(storeWord, r0, r8, 12, 0)
	program.emit(storeDouble, r0, r9, 16, 0)
	program.label("dropped")
	program.emit(moveImmediate, r0, 0, 0, dropPacket)
	program.emit(exit, 0, 0, 0, 0)
}

// A frame shorter than offset plus length is dropped as malformed.
func (program *assembler) loadBytes(offset, slot, length int32) {
	program.emit(move, r1, r6, 0, 0)
	program.emit(moveImmediate, r2, 0, 0, offset)
	program.stackAddress(r3, slot)
	program.emit(moveImmediate, r4, 0, 0, length)
	program.emit(call, 0, 0, 0, loadPacketBytes)
	program.jumpTo(dropLabel(malformed), jumpNotEqualImmediate, r0, 0, 0)
}

// r6 holds the packet for the rest of the program.
func (program *assembler) start() {
	program.emit(move, r6, r1, 0, 0)
	for _, register := range []int{r7, r8, r9} {
		program.emit(moveImmediate, register, 0, 0, 0)
	}
	// The protocol member lies at offset 16 of struct __sk_buff.
	program.emit(loadWord, r2, r6, 16, 0)
}

// The frame's Ethernet header takes 14 bytes, and an IPv4 header without options 20.
const ipHeader, transportHeader = 14, 34

// ingressProgram drops each inbound packet that the rules leave no room for. Without connection
// tracking, it judges a TCP connection by its SYN alone and a UDP datagram by its ports.
func ingressProgram(rules Rules, state maps) []byte {
	program := newAssembler()
	program.start()
	program.jumpTo("pass", jumpEqualImmediate, r2, 0, etherTypeARP)
	program.jumpTo(dropLabel(otherEtherType), jumpNotEqualImmediate, r2, 0, etherTypeIPv4)
	program.loadBytes(ipHeader, -24, 20)
	program.emit(loadByte, r2, r10, -24, 0)
	// The first byte must be 0x45, which states version 4 and a header of five words.
	program.jumpTo(dropLabel(withOptions), jumpNotEqualImmediate, r2, 0, 0x45)
	program.emit(loadWord, r7, r10, -12, 0)
	// A fragment past the first holds only payload, and the datagram's first fragment holds its ports.
	program.emit(loadHalf, r2, r10, -18, 0)
	program.emit(toBigEndian, r2, 0, 0, 16)
	program.emit(andImmediate, r2, 0, 0, 0x1fff)
	program.jumpTo("pass", jumpNotEqualImmediate, r2, 0, 0)
	program.emit(loadByte, r2, r10, -15, 0)
	program.jumpTo("pass", jumpEqualImmediate, r2, 0, 1)
	program.jumpTo("tcp", jumpEqualImmediate, r2, 0, 6)
	program.jumpTo("udp", jumpEqualImmediate, r2, 0, 17)
	program.jumpTo(dropLabel(otherProtocol), jump, 0, 0, 0)

	program.label("udp")
	program.loadBytes(transportHeader, -40, 4)
	program.emit(loadHalf, r8, r10, -38, 0)
	program.emit(toBigEndian, r8, 0, 0, 16)
	for _, port := range rules.UDPPorts {
		program.jumpTo("pass", jumpEqualImmediate, r8, 0, int32(port))
	}
	// A DHCP server answers from port 67 to port 68.
	program.emit(loadHalf, r2, r10, -40, 0)
	program.emit(toBigEndian, r2, 0, 0, 16)
	program.jumpTo("ephemeral", jumpNotEqualImmediate, r2, 0, 67)
	program.jumpTo("pass", jumpEqualImmediate, r8, 0, 68)
	// An answer to the machine's own datagram goes to an ephemeral port.
	program.label("ephemeral")
	program.jumpTo(dropLabel(closedUDPPort), jumpLessImmediate, r8, 0, int32(rules.LowestEphemeralPort))
	program.jumpTo(dropLabel(closedUDPPort), jumpGreaterImmediate, r8, 0, int32(rules.HighestEphemeralPort))
	program.jumpTo("pass", jump, 0, 0, 0)

	program.label("tcp")
	program.loadBytes(transportHeader, -40, 14)
	program.emit(loadHalf, r8, r10, -38, 0)
	program.emit(toBigEndian, r8, 0, 0, 16)
	// Every segment to a port with a source list is checked, so a forged ACK cannot answer a SYN cookie.
	if len(rules.TCPSources) > 0 {
		for _, list := range rules.TCPSources {
			program.jumpTo("sourced", jumpEqualImmediate, r8, 0, int32(list.Port))
		}
		program.jumpTo("flags", jump, 0, 0, 0)
		program.label("sourced")
		// The key holds the length of a whole port and address, the port, and the source.
		program.emit(storeWordImmediate, r10, 0, -84, 64)
		program.emit(storeWord, r10, r8, -80, 0)
		program.emit(storeWord, r10, r7, -76, 0)
		program.lookupAt(state.sources, -84)
		program.jumpTo(dropLabel(unlistedSource), jumpEqualImmediate, r0, 0, 0)
		program.label("flags")
	}
	program.emit(loadByte, r2, r10, -27, 0)
	// Of FIN 1, SYN 2, RST 4, and ACK 16, a connection request holds SYN alone.
	program.emit(andImmediate, r2, 0, 0, 0x17)
	program.jumpTo("pass", jumpNotEqualImmediate, r2, 0, 2)
	for _, limit := range rules.TCPLimits {
		program.jumpTo(fmt.Sprint("limited-", limit.Port), jumpEqualImmediate, r8, 0, int32(limit.Port))
	}
	for _, port := range rules.TCPPorts {
		program.jumpTo("pass", jumpEqualImmediate, r8, 0, int32(port))
	}
	program.jumpTo(dropLabel(closedTCPPort), jump, 0, 0, 0)

	// The stack holds the source at -44, as the key of blocked and rate, and the source and port at -56,
	// as the key of open.
	for _, limit := range rules.TCPLimits {
		program.label(fmt.Sprint("limited-", limit.Port))
		program.emit(storeWord, r10, r7, -44, 0)
		program.emit(storeWord, r10, r7, -56, 0)
		program.emit(storeWord, r10, r8, -52, 0)
		program.lookupAt(state.blocked, -44)
		program.jumpTo(fmt.Sprint("unblocked-", limit.Port), jumpEqualImmediate, r0, 0, 0)
		program.emit(loadDouble, r9, r0, 0, 0)
		program.emit(call, 0, 0, 0, monotonicTime)
		program.emit(move, r2, r9, 0, 0)
		program.emit(moveImmediate, r9, 0, 0, 0)
		program.jumpTo(dropLabel(blockedSource), jumpGreater, r2, r0, 0)
		program.label(fmt.Sprint("unblocked-", limit.Port))
		program.lookupAt(state.open, -56)
		program.jumpTo("rate", jumpEqualImmediate, r0, 0, 0)
		program.emit(loadDouble, r2, r0, 0, 0)
		program.jumpTo("block", jumpSignedGreaterOrEqualImmediate, r2, 0, int32(limit.OpenConnections))
		program.jumpTo("rate", jump, 0, 0, 0)
	}
	if len(rules.TCPLimits) > 0 {
		program.label("block")
		program.block(state.blocked, -44, rules.BlockSeconds)
		program.jumpTo(dropLabel(connectionLimit), jump, 0, 0, 0)

		program.label("rate")
		if rules.Rate != nil {
			// The generic cell rate algorithm keeps one time for each source: the time at which its bucket is
			// full again. A request moves it one interval on, up to the burst's length ahead of now.
			interval := uint64(time.Second) / uint64(rules.Rate.PerSecond)
			program.emit(call, 0, 0, 0, monotonicTime)
			program.emit(move, r9, r0, 0, 0)
			program.lookupAt(state.rate, -44)
			program.jumpTo("first-request", jumpEqualImmediate, r0, 0, 0)
			program.emit(loadDouble, r2, r0, 0, 0)
			program.jumpTo("behind", jumpAtLeast, r2, r9, 0)
			program.emit(move, r2, r9, 0, 0)
			program.label("behind")
			program.emit(move, r3, r2, 0, 0)
			program.emit(subtract, r3, r9, 0, 0)
			program.constant(r4, interval*uint64(rules.Rate.Burst-1))
			program.emit(moveImmediate, r9, 0, 0, 0)
			program.jumpTo(dropLabel(rateLimit), jumpGreater, r3, r4, 0)
			program.constant(r3, interval)
			program.emit(add, r2, r3, 0, 0)
			program.emit(storeDouble, r0, r2, 0, 0)
			program.jumpTo("pass", jump, 0, 0, 0)
			program.label("first-request")
			program.constant(r2, interval)
			program.emit(add, r9, r2, 0, 0)
			program.emit(storeDouble, r10, r9, -64, 0)
			program.updateAt(state.rate, -44, -64, 0)
			program.emit(moveImmediate, r9, 0, 0, 0)
		}
		program.jumpTo("pass", jump, 0, 0, 0)
	}

	program.label("pass")
	program.emit(moveImmediate, r0, 0, 0, passPacket)
	program.emit(exit, 0, 0, 0, 0)
	used := []int{otherEtherType, malformed, withOptions, otherProtocol, closedTCPPort, closedUDPPort}
	if len(rules.TCPLimits) > 0 {
		used = append(used, blockedSource, connectionLimit)
		if rules.Rate != nil {
			used = append(used, rateLimit)
		}
	}
	if len(rules.TCPSources) > 0 {
		used = append(used, unlistedSource)
	}
	program.dropTargets(state.drops, used...)
	return program.assemble()
}

// block puts the source at the key's slot into the blocked map until blockSeconds from now.
func (program *assembler) block(blocked int, keyOffset int32, blockSeconds int) {
	program.emit(call, 0, 0, 0, monotonicTime)
	program.constant(r1, uint64(blockSeconds)*uint64(time.Second))
	program.emit(add, r0, r1, 0, 0)
	program.emit(storeDouble, r10, r0, -72, 0)
	program.updateAt(blocked, keyOffset, -72, 0)
}

// egressProgram drops each IPv6 packet, and each packet to a restricted address whose cgroup the allowed
// map lacks for the address. kernelCgroup, where present, is the ID that the kernel's own segments carry.
func egressProgram(rules Rules, state maps, kernelCgroup *uint64) []byte {
	program := newAssembler()
	program.start()
	program.jumpTo(dropLabel(otherEtherType), jumpEqualImmediate, r2, 0, etherTypeIPv6)
	program.jumpTo("pass", jumpNotEqualImmediate, r2, 0, etherTypeIPv4)
	program.loadBytes(ipHeader, -24, 20)
	program.emit(loadWord, r7, r10, -8, 0)
	for _, address := range rules.RestrictedAddresses {
		bytes := address.As4()
		program.jumpTo("restricted", jumpEqualWordImmediate, r7, 0, int32(binary.NativeEndian.Uint32(bytes[:])))
	}
	program.label("pass")
	program.emit(moveImmediate, r0, 0, 0, passPacket)
	program.emit(exit, 0, 0, 0, 0)
	used := []int{otherEtherType, malformed}
	if len(rules.RestrictedAddresses) > 0 {
		used = append(used, restrictedAddress)
		drop := dropLabel(restrictedAddress)
		program.label("restricted")
		program.emit(move, r1, r6, 0, 0)
		program.emit(call, 0, 0, 0, socketCgroup)
		program.emit(move, r9, r0, 0, 0)
		program.emit(storeDouble, r10, r9, -56, 0)
		program.emit(storeWord, r10, r7, -48, 0)
		program.emit(storeWordImmediate, r10, 0, -44, 0)
		program.lookupAt(state.allowed, -56)
		program.jumpTo("pass", jumpNotEqualImmediate, r0, 0, 0)
		// The kernel sends some segments of its own, such as the last ACK of a connection that it holds in its
		// wait state. A segment of headers alone with its SYN flag clear, such as that ACK, only continues a connection.
		if kernelCgroup == nil {
			program.jumpTo(drop, jump, 0, 0, 0)
		} else {
			program.constant(r1, *kernelCgroup)
			program.jumpTo(drop, jumpNotEqual, r9, r1, 0)
			program.emit(loadByte, r2, r10, -24, 0)
			program.jumpTo(drop, jumpNotEqualImmediate, r2, 0, 0x45)
			program.emit(loadByte, r2, r10, -15, 0)
			program.jumpTo(drop, jumpNotEqualImmediate, r2, 0, 6)
			// The mask holds the flag for more fragments and the fragment's offset.
			program.emit(loadHalf, r2, r10, -18, 0)
			program.emit(toBigEndian, r2, 0, 0, 16)
			program.emit(andImmediate, r2, 0, 0, 0x3fff)
			program.jumpTo(drop, jumpNotEqualImmediate, r2, 0, 0)
			program.loadBytes(transportHeader, -40, 14)
			program.emit(loadByte, r2, r10, -27, 0)
			program.emit(andImmediate, r2, 0, 0, 2)
			program.jumpTo(drop, jumpNotEqualImmediate, r2, 0, 0)
			// The packet's length is that of the two headers, where the high four bits of byte 12 of the TCP header
			// count its words.
			program.emit(loadByte, r3, r10, -28, 0)
			program.emit(andImmediate, r3, 0, 0, 0xf0)
			program.emit(shiftRightImmediate, r3, 0, 0, 2)
			program.emit(addImmediate, r3, 0, 0, 20)
			program.emit(loadHalf, r2, r10, -22, 0)
			program.emit(toBigEndian, r2, 0, 0, 16)
			program.jumpTo(drop, jumpNotEqual, r2, r3, 0)
			program.jumpTo("pass", jump, 0, 0, 0)
		}
	}
	program.dropTargets(state.drops, used...)
	return program.assemble()
}

// countProgram counts each source's open connections to each limited port, and blocks a source whose
// count passes the port's limit. It runs on a cgroup, for each TCP socket below it.
func countProgram(rules Rules, state maps) []byte {
	program := newAssembler()
	program.emit(move, r6, r1, 0, 0)
	// These read struct bpf_sock_ops: op at offset 0, where 5 is a passive establishment and 10 a state change,
	// args[1] at 8, where 7 is closed, remote_ip4 at 24, and local_port at 68. Flag 4 reports state changes.
	program.emit(loadWord, r2, r6, 0, 0)
	program.jumpTo("established", jumpEqualImmediate, r2, 0, 5)
	program.jumpTo("out", jumpNotEqualImmediate, r2, 0, 10)
	program.emit(loadWord, r2, r6, 8, 0)
	program.jumpTo("out", jumpNotEqualImmediate, r2, 0, 7)
	key := func() {
		program.emit(loadWord, r7, r6, 24, 0)
		program.emit(loadWord, r8, r6, 68, 0)
		program.emit(storeWord, r10, r7, -8, 0)
		program.emit(storeWord, r10, r8, -4, 0)
	}
	key()
	program.lookupAt(state.open, -8)
	program.jumpTo("out", jumpEqualImmediate, r0, 0, 0)
	program.emit(moveImmediate, r1, 0, 0, -1)
	program.emit(atomicAddDouble, r0, r1, 0, 0)
	program.jumpTo("out", jump, 0, 0, 0)

	program.label("established")
	key()
	for _, limit := range rules.TCPLimits {
		program.jumpTo(fmt.Sprint("port-", limit.Port), jumpEqualImmediate, r8, 0, int32(limit.Port))
	}
	program.jumpTo("out", jump, 0, 0, 0)
	for _, limit := range rules.TCPLimits {
		program.label(fmt.Sprint("port-", limit.Port))
		program.emit(moveImmediate, r9, 0, 0, int32(limit.OpenConnections))
		program.jumpTo("count", jump, 0, 0, 0)
	}
	if len(rules.TCPLimits) > 0 {
		program.label("count")
		program.lookupAt(state.open, -8)
		program.jumpTo("add", jumpNotEqualImmediate, r0, 0, 0)
		program.emit(moveImmediate, r1, 0, 0, 0)
		program.emit(storeDouble, r10, r1, -16, 0)
		// Flag 1 is BPF_NOEXIST, which keeps the count that another processor added meanwhile.
		program.updateAt(state.open, -8, -16, 1)
		program.lookupAt(state.open, -8)
		program.jumpTo("out", jumpEqualImmediate, r0, 0, 0)
		program.label("add")
		program.emit(moveImmediate, r1, 0, 0, 1)
		program.emit(atomicAddDouble, r0, r1, 0, 0)
		program.emit(loadDouble, r2, r0, 0, 0)
		program.jumpTo("watch", jumpSignedLessOrEqualRegister, r2, r9, 0)
		program.block(state.blocked, -8, rules.BlockSeconds)
		// The socket reports its close only with this flag.
		program.label("watch")
		program.emit(move, r1, r6, 0, 0)
		program.emit(moveImmediate, r2, 0, 0, 4)
		program.emit(call, 0, 0, 0, setCallbackFlag)
	}
	program.label("out")
	program.emit(moveImmediate, r0, 0, 0, 1)
	program.emit(exit, 0, 0, 0, 0)
	return program.assemble()
}
