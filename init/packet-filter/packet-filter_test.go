package packetfilter

import (
	"confined/init/loopback"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// The test binary under the argument "connect" connects to the address and prints the result.
func TestMain(testSuite *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == "connect" {
		fmt.Print(connects(os.Args[2]))
		os.Exit(0)
	}
	os.Exit(testSuite.Run())
}

// connects reports whether a TCP connection to the address opens within half a second.
func connects(address string) bool {
	connection, err := net.DialTimeout("tcp4", address, 500*time.Millisecond)
	if err != nil {
		return false
	}
	connection.Close()
	return true
}

// skipWithoutBPF skips a test of a process that the kernel refuses to load programs for, as in a user namespace.
func skipWithoutBPF(t *testing.T) {
	descriptor, err := newMap(arrayMap, 4, 8, 1, 0)
	if errors.Is(err, syscall.EPERM) {
		t.Skip("loading a program takes CAP_BPF in the first user namespace")
	}
	if err != nil {
		t.Fatal(err)
	}
	syscall.Close(descriptor)
}

// An Ethernet frame from 192.0.2.1 to 192.0.2.2 with an IPv4 header of five words.
func frame(protocol byte, sourcePort, destinationPort uint16, tcpFlags byte, change func([]byte)) []byte {
	packet := make([]byte, 64)
	binary.BigEndian.PutUint16(packet[12:], 0x0800)
	packet[14], packet[23] = 0x45, protocol
	copy(packet[26:], []byte{192, 0, 2, 1, 192, 0, 2, 2})
	binary.BigEndian.PutUint16(packet[34:], sourcePort)
	binary.BigEndian.PutUint16(packet[36:], destinationPort)
	packet[47] = tcpFlags
	if change != nil {
		change(packet)
	}
	return packet
}

// run returns the verdict of the program on the frame, from the kernel's test run.
func run(t *testing.T, program int, packet []byte) int {
	attributes := struct {
		program, verdict, packetSize, outputSize uint32
		packet, output                           unsafe.Pointer
		repeat, duration                         uint32
	}{program: uint32(program), packetSize: uint32(len(packet)), packet: unsafe.Pointer(&packet[0])}
	if _, err := callBPF(testProgram, unsafe.Pointer(&attributes), unsafe.Sizeof(attributes)); err != nil {
		t.Fatal(err)
	}
	return int(attributes.verdict)
}

// A lookup's key and value lie on the stack of its goroutine, which Go moves when a call needs more of it.
func TestLookupFillsItsValueAtEveryStackDepth(t *testing.T) {
	skipWithoutBPF(t)
	descriptor, err := newMap(arrayMap, 4, 8, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Close(descriptor) })
	const stored = 0x0102030405060708
	if err := onEntry(updateEntry, descriptor, make([]byte, 4), binary.NativeEndian.AppendUint64(nil, stored)); err != nil {
		t.Fatal(err)
	}
	for depth := range 4000 {
		read := make(chan uint64)
		go func() { read <- lookupBelow(depth, descriptor) }()
		if value := <-read; value != stored {
			t.Fatalf("under %d frames the lookup read %#x", depth, value)
		}
	}
}

// lookupBelow returns the one entry of the map, which it reads under the given number of its own frames.
//
//go:noinline
func lookupBelow(frames, descriptor int) uint64 {
	var padding [48]byte
	if frames > 0 {
		value := lookupBelow(frames-1, descriptor)
		runtime.KeepAlive(&padding)
		return value
	}
	value := make([]byte, 8)
	if err := onEntry(lookupEntry, descriptor, make([]byte, 4), value); err != nil {
		panic(err)
	}
	return binary.NativeEndian.Uint64(value)
}

// testMaps returns the programs' maps, which close with the test.
func testMaps(t *testing.T) maps {
	state, err := newMaps()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, descriptor := range []int{state.blocked, state.rate, state.open, state.drops, state.allowed, state.sources} {
			syscall.Close(descriptor)
		}
	})
	return state
}

func loadedIngress(t *testing.T, rules Rules) int {
	state := testMaps(t)
	program, err := load(3, ingressProgram(rules, state), 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Close(program) })
	return program
}

func TestIngressVerdictsOfSourceLists(t *testing.T) {
	skipWithoutBPF(t)
	// frame sends from 192.0.2.1. Port 80 lists its prefix, port 25 another one, and port 443 no list.
	rules := Rules{TCPPorts: []int{25, 80, 443}, TCPSources: []TCPSourceList{
		{Port: 80, Sources: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("192.0.2.0/24")}},
		{Port: 25, Sources: []netip.Prefix{netip.MustParsePrefix("192.0.2.9/32")}},
	}}
	state := testMaps(t)
	if err := state.listSources(rules.TCPSources); err != nil {
		t.Fatal(err)
	}
	program, err := load(3, ingressProgram(rules, state), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(program)
	const tcp, syn, ack = 6, 2, 16
	from := func(last byte) func([]byte) { return func(packet []byte) { packet[29] = last } }
	for _, check := range []struct {
		name    string
		packet  []byte
		verdict int
	}{
		{"a request from within a prefix", frame(tcp, 5000, 80, syn, nil), passPacket},
		{"a request from outside the port's list", frame(tcp, 5000, 25, syn, nil), dropPacket},
		{"an acknowledgment from outside the port's list", frame(tcp, 5000, 25, ack, nil), dropPacket},
		{"a request from a listed address", frame(tcp, 5000, 25, syn, from(9)), passPacket},
		{"a request to a port without a list", frame(tcp, 5000, 443, syn, nil), passPacket},
		{"a segment to an ephemeral port", frame(tcp, 80, 40000, ack, nil), passPacket},
		{"a request to a closed port", frame(tcp, 5000, 8080, syn, nil), dropPacket},
	} {
		if verdict := run(t, program, check.packet); verdict != check.verdict {
			t.Errorf("%s got the verdict %d in place of %d", check.name, verdict, check.verdict)
		}
	}
}

func TestIngressVerdicts(t *testing.T) {
	skipWithoutBPF(t)
	program := loadedIngress(t, Rules{TCPPorts: []int{80, 25}, UDPPorts: []int{41641}, LowestEphemeralPort: 32768, HighestEphemeralPort: 60999})
	const tcp, udp, icmp, syn, ack = 6, 17, 1, 2, 16
	for _, check := range []struct {
		name    string
		packet  []byte
		verdict int
	}{
		{"a connection request to an open port", frame(tcp, 5000, 80, syn, nil), passPacket},
		{"a connection request to a closed port", frame(tcp, 5000, 8080, syn, nil), dropPacket},
		{"a segment of a connection to any port", frame(tcp, 443, 40000, ack, nil), passPacket},
		{"the answer to a connection request", frame(tcp, 443, 40000, syn|ack, nil), passPacket},
		{"a datagram to a listed port", frame(udp, 5000, 41641, 0, nil), passPacket},
		{"a datagram to an ephemeral port", frame(udp, 53, 40000, 0, nil), passPacket},
		{"a datagram of a DHCP server", frame(udp, 67, 68, 0, nil), passPacket},
		{"a datagram to a closed port", frame(udp, 5000, 123, 0, nil), dropPacket},
		{"a datagram past the ephemeral ports", frame(udp, 5000, 61000, 0, nil), dropPacket},
		{"an ICMP message", frame(icmp, 0, 0, 0, nil), passPacket},
		{"a packet of IGMP", frame(2, 0, 0, 0, nil), dropPacket},
		{"a fragment past the first", frame(udp, 0, 123, 0, func(packet []byte) { packet[21] = 10 }), passPacket},
		{"a packet with IP options", frame(tcp, 5000, 80, syn, func(packet []byte) { packet[14] = 0x46 }), dropPacket},
		{"an IPv6 packet", frame(tcp, 5000, 80, syn, func(packet []byte) { binary.BigEndian.PutUint16(packet[12:], 0x86dd) }), dropPacket},
		{"an ARP packet", frame(tcp, 0, 0, 0, func(packet []byte) { binary.BigEndian.PutUint16(packet[12:], 0x0806) }), passPacket},
	} {
		if verdict := run(t, program, check.packet); verdict != check.verdict {
			t.Errorf("%s: verdict %d, not %d", check.name, verdict, check.verdict)
		}
	}
}

func TestIngressDropsAConnectionRequestPastTheRateAndGoesOnAfterAPause(t *testing.T) {
	skipWithoutBPF(t)
	program := loadedIngress(t, Rules{TCPLimits: []TCPLimit{{Port: 80, OpenConnections: 100}}, Rate: &Rate{PerSecond: 2, Burst: 3}, BlockSeconds: 600})
	request := frame(6, 5000, 80, 2, nil)
	for index, verdict := range []int{passPacket, passPacket, passPacket, dropPacket, dropPacket} {
		if got := run(t, program, request); got != verdict {
			t.Errorf("request %d: verdict %d, not %d", index+1, got, verdict)
		}
	}
	other := frame(6, 5000, 80, 2, func(packet []byte) { packet[29] = 9 })
	if got := run(t, program, other); got != passPacket {
		t.Errorf("a request of another source: verdict %d", got)
	}
	time.Sleep(600 * time.Millisecond)
	if got := run(t, program, request); got != passPacket {
		t.Errorf("a request after a pause: verdict %d", got)
	}
}

// A test run's packet belongs to a socket of the test's own cgroup, whose ID stands here for the one of
// the kernel's own segments.
func TestEgressPassesOfTheKernelsSegmentsOnlyThoseWithoutSYNAndPayload(t *testing.T) {
	skipWithoutBPF(t)
	state := testMaps(t)
	membership, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	var cgroup syscall.Stat_t
	if err := syscall.Stat("/sys/fs/cgroup"+strings.TrimSpace(strings.TrimPrefix(string(membership), "0::")), &cgroup); err != nil {
		t.Fatal(err)
	}
	rules := Rules{RestrictedAddresses: []netip.Addr{netip.MustParseAddr("192.0.2.2")}}
	program, err := load(3, egressProgram(rules, state, &cgroup.Ino), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(program)
	others, err := load(3, egressProgram(rules, state, nil), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(others)
	const tcp, udp, syn, reset, ack = 6, 17, 2, 4, 16
	// A segment of two headers of 20 bytes, with payload bytes behind them.
	segment := func(protocol, flags byte, payload int, change func([]byte)) []byte {
		return frame(protocol, 40000, 80, flags, func(packet []byte) {
			binary.BigEndian.PutUint16(packet[16:], uint16(40+payload))
			packet[46] = 5 << 4
			if change != nil {
				change(packet)
			}
		})
	}
	for _, check := range []struct {
		name    string
		packet  []byte
		verdict int
	}{
		{"an ACK without payload", segment(tcp, ack, 0, nil), passPacket},
		{"a reset without payload", segment(tcp, reset, 0, nil), passPacket},
		{"a segment with payload", segment(tcp, ack, 1, nil), dropPacket},
		{"a connection request", segment(tcp, syn, 0, nil), dropPacket},
		{"the answer to a connection request", segment(tcp, syn|ack, 0, nil), dropPacket},
		{"a first fragment", segment(tcp, ack, 0, func(packet []byte) { packet[20] = 0x20 }), dropPacket},
		{"a datagram", segment(udp, ack, 0, nil), dropPacket},
		{"a segment to another address", segment(tcp, ack, 1, func(packet []byte) { packet[33] = 3 }), passPacket},
	} {
		if verdict := run(t, program, check.packet); verdict != check.verdict {
			t.Errorf("%s: verdict %d, not %d", check.name, verdict, check.verdict)
		}
	}
	if verdict := run(t, others, segment(tcp, ack, 0, nil)); verdict != dropPacket {
		t.Errorf("an ACK without payload of an unlisted cgroup: verdict %d", verdict)
	}
}

// The test runs itself again in a network namespace and a cgroup of its own, where it attaches the
// programs to loopback.
func TestAttachedProgramsLimitConnectionsAndRestrictAnAddress(t *testing.T) {
	skipWithoutBPF(t)
	cgroup := os.Getenv("PACKET_FILTER_TEST_CGROUP")
	if cgroup == "" {
		cgroup = fmt.Sprintf("/sys/fs/cgroup/packet-filter-test-%d", os.Getpid())
		for _, path := range []string{cgroup, cgroup + "/allowed", cgroup + "/other"} {
			if err := os.Mkdir(path, 0o755); err != nil {
				t.Fatal(err)
			}
			defer func() {
				for deadline := time.Now().Add(time.Second); os.Remove(path) != nil && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
				}
			}()
		}
		command := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
		command.Env = append(os.Environ(), "PACKET_FILTER_TEST_CGROUP="+cgroup)
		directory, err := os.Open(cgroup)
		if err != nil {
			t.Fatal(err)
		}
		defer directory.Close()
		command.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET, UseCgroupFD: true, CgroupFD: int(directory.Fd())}
		output, err := command.CombinedOutput()
		if err != nil || strings.Contains(string(output), "--- SKIP") {
			t.Fatalf("%v\n%s", err, output)
		}
		return
	}
	socket, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := loopback.BringUp(socket); err != nil {
		t.Fatal(err)
	}
	syscall.Close(socket)
	// The limited port listens on a socket of both families, whose IPv4 connections the programs count too.
	for _, address := range []string{":8025", ":8080", ":8081", ":8082", ":8083"} {
		listener, err := net.Listen("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		go func() {
			for {
				accepted, err := listener.Accept()
				if err != nil {
					return
				}
				// The server's side closes once the client's side has.
				go func() {
					accepted.Read(make([]byte, 1))
					accepted.Close()
				}()
			}
		}()
	}
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	var allowed syscall.Stat_t
	if err := syscall.Stat(cgroup+"/allowed", &allowed); err != nil {
		t.Fatal(err)
	}
	restricted := netip.MustParseAddr("127.0.0.2")
	filter, err := Attach(Rules{TCPPorts: []int{8025, 8080, 8082, 8083}, TCPSources: []TCPSourceList{
		{Port: 8082, Sources: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}},
		{Port: 8083, Sources: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}},
	}, LowestEphemeralPort: 32768, HighestEphemeralPort: 60999,
		TCPLimits: []TCPLimit{{Port: 8025, OpenConnections: 2}}, BlockSeconds: 2,
		RestrictedAddresses: []netip.Addr{restricted}}, cgroup, []int{lo.Index})
	if err != nil {
		t.Fatal(err)
	}
	if err := filter.Allow("allowed", allowed.Ino, []netip.Addr{restricted}); err != nil {
		t.Fatal(err)
	}
	if !connects("127.0.0.1:8080") || connects("127.0.0.1:8081") {
		t.Error("the listed port refused a connection, or the unlisted port took one")
	}
	if !connects("127.0.0.1:8082") || connects("127.0.0.1:8083") {
		t.Error("a listed source was refused, or an unlisted one connected")
	}
	// Five connections one after another stay within a limit of two open ones.
	for index := range 5 {
		if !connects("127.0.0.1:8025") {
			t.Fatalf("connection %d, after the earlier ones closed, failed", index+1)
		}
		time.Sleep(50 * time.Millisecond)
	}
	var open []net.Conn
	for range 2 {
		connection, err := net.DialTimeout("tcp4", "127.0.0.1:8025", 500*time.Millisecond)
		if err != nil {
			t.Fatal(err)
		}
		open = append(open, connection)
	}
	time.Sleep(50 * time.Millisecond)
	if connects("127.0.0.1:8025") {
		t.Error("a third open connection opened under a limit of two")
	}
	for _, connection := range open {
		connection.Close()
	}
	time.Sleep(50 * time.Millisecond)
	if connects("127.0.0.1:8025") || !connects("127.0.0.1:8080") {
		t.Error("the blocked source reached the limited port, or lost the port without a limit")
	}
	time.Sleep(2500 * time.Millisecond)
	if !connects("127.0.0.1:8025") {
		t.Error("the source stayed blocked past block_seconds")
	}
	connectsFrom := func(group string) string {
		directory, err := os.Open(cgroup + group)
		if err != nil {
			t.Fatal(err)
		}
		defer directory.Close()
		command := exec.Command(os.Args[0], "connect", "127.0.0.2:8080")
		command.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(directory.Fd())}
		output, err := command.Output()
		if err != nil {
			t.Fatal(err)
		}
		return string(output)
	}
	// The client closes first, so the kernel acknowledges the server's FIN for a socket in its wait state.
	for range 5 {
		if connectsFrom("/allowed") != "true" {
			t.Error("a listed cgroup did not reach the restricted address")
		}
	}
	time.Sleep(time.Second)
	allowedDrops, err := filter.Drops()
	if err != nil {
		t.Fatal(err)
	}
	for _, drop := range allowedDrops {
		if drop.Reason == reasons[restrictedAddress] {
			t.Errorf("connections of a listed cgroup alone led to drops: %+v", drop)
		}
	}
	if connectsFrom("/other") != "false" {
		t.Error("another cgroup reached the restricted address")
	}
	// A cgroup made anew under the same path has another ID, which Allow puts in place of the earlier one.
	if err := os.Remove(cgroup + "/allowed"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(cgroup+"/allowed", 0o755); err != nil {
		t.Fatal(err)
	}
	if connectsFrom("/allowed") != "false" {
		t.Error("the new cgroup reached the restricted address ahead of Allow")
	}
	if err := syscall.Stat(cgroup+"/allowed", &allowed); err != nil {
		t.Fatal(err)
	}
	if err := filter.Allow("allowed", allowed.Ino, []netip.Addr{restricted}); err != nil {
		t.Fatal(err)
	}
	if connectsFrom("/allowed") != "true" {
		t.Error("the new cgroup did not reach the restricted address after Allow")
	}
	drops, err := filter.Drops()
	if err != nil {
		t.Fatal(err)
	}
	counted := map[string]bool{}
	for _, drop := range drops {
		counted[drop.Reason] = drop.Count > 0
	}
	for _, reason := range []int{closedTCPPort, blockedSource, connectionLimit, restrictedAddress, unlistedSource} {
		if !counted[reasons[reason]] {
			t.Errorf("no count of %s in %+v", reasons[reason], drops)
		}
	}
}

// A table without limits and restrictions leaves each program's parts for them out.
func TestProgramsOfEmptyRulesPassTheVerifier(t *testing.T) {
	skipWithoutBPF(t)
	state := testMaps(t)
	for programClass, instructions := range map[int][][]byte{3: {ingressProgram(Rules{}, state), egressProgram(Rules{}, state, nil)}, 13: {countProgram(Rules{}, state)}} {
		for _, program := range instructions {
			descriptor, err := load(programClass, program, 0)
			if err != nil {
				t.Fatal(err)
			}
			syscall.Close(descriptor)
		}
	}
}

func TestDenyProgramDropsPacketsToTheAddressesApartFromDNS(t *testing.T) {
	skipWithoutBPF(t)
	denied := []netip.Addr{netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("fd00:ec2::254")}
	// The test run of a cgroup program takes the frame's header off.
	program, err := load(cgroupSKBProgram, denyProgram(denied), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(program)
	// An Ethernet frame with an IPv6 header to the address and a TCP or UDP header.
	sixFrame := func(protocol byte, destinationPort uint16, address string) []byte {
		packet := make([]byte, 80)
		binary.BigEndian.PutUint16(packet[12:], 0x86dd)
		packet[14], packet[18], packet[19], packet[20] = 0x60, 0, 20, protocol
		destination := netip.MustParseAddr(address).As16()
		copy(packet[38:], destination[:])
		binary.BigEndian.PutUint16(packet[56:], destinationPort)
		return packet
	}
	for _, sent := range []struct {
		description string
		packet      []byte
		verdict     int
	}{
		{"TCP to a denied address", frame(6, 40000, 80, 2, nil), 0},
		{"UDP to a denied address", frame(17, 40000, 80, 0, nil), 0},
		{"DNS over UDP to a denied address", frame(17, 40000, 53, 0, nil), 1},
		{"DNS over TCP to a denied address", frame(6, 40000, 53, 2, nil), 1},
		{"ICMP to a denied address", frame(1, 0, 0, 0, nil), 0},
		{"a later fragment to a denied address", frame(17, 40000, 53, 0, func(packet []byte) { packet[21] = 1 }), 0},
		{"TCP to another address", frame(6, 40000, 80, 2, func(packet []byte) { packet[33] = 3 }), 1},
		{"TCP to a denied IPv6 address", sixFrame(6, 80, "fd00:ec2::254"), 0},
		{"DNS to a denied IPv6 address", sixFrame(17, 53, "fd00:ec2::254"), 1},
		{"TCP to another IPv6 address", sixFrame(6, 80, "fd00:ec2::253"), 1},
	} {
		if verdict := run(t, program, sent.packet); verdict != sent.verdict {
			t.Errorf("%s got the verdict %d in place of %d", sent.description, verdict, sent.verdict)
		}
	}
}

func TestDenyAttachesTwiceToOneCgroup(t *testing.T) {
	skipWithoutBPF(t)
	cgroup, err := os.MkdirTemp("/sys/fs/cgroup", "deny-test-")
	if err != nil {
		t.Skipf("making a cgroup takes user 0: %v", err)
	}
	defer os.Remove(cgroup)
	for _, address := range []string{"192.0.2.2", "192.0.2.3"} {
		if err := Deny(cgroup, []netip.Addr{netip.MustParseAddr(address)}); err != nil {
			t.Error(err)
		}
	}
}

func TestDenyProgramsOfEachFamilyPassTheVerifier(t *testing.T) {
	skipWithoutBPF(t)
	for _, addresses := range [][]netip.Addr{nil, {netip.MustParseAddr("192.0.2.2")}, {netip.MustParseAddr("fd00:ec2::254")}} {
		program, err := load(cgroupSKBProgram, denyProgram(addresses), 0)
		if err != nil {
			t.Errorf("the program of %v: %v", addresses, err)
			continue
		}
		syscall.Close(program)
	}
}
