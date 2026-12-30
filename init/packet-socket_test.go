package main

import (
	"confined/init/loopback"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"syscall"
	"testing"
	"unsafe"
)

// The numbers of setsockopt, getsockopt, and io_uring_setup are those of the kernel's tables.
func TestPacketBypassFilterRefusesTheOptionThatSendsPastThePacketFilter(t *testing.T) {
	const allowed, notPermitted, killed = 0x7fff0000, 0x00050001, 0x80000000
	for name, numbers := range map[string]struct{ architecture, other, setsockopt, getsockopt uint32 }{
		"arm64": {0xc00000b7, 0xc000003e, 208, 209}, "amd64": {0xc000003e, 0xc00000b7, 54, 55},
	} {
		filter := packetBypassFilter(systemCallNumbers[name])
		for _, call := range []struct {
			description          string
			architecture, number uint32
			arguments            []uint64
			expected             uint32
		}{
			{"setsockopt with PACKET_QDISC_BYPASS", numbers.architecture, numbers.setsockopt, []uint64{3, 263, 20}, notPermitted},
			{"setsockopt with PACKET_QDISC_BYPASS and bits above the low words", numbers.architecture, numbers.setsockopt, []uint64{3, 0x100000107, 0x100000014}, notPermitted},
			{"setsockopt with PACKET_FANOUT", numbers.architecture, numbers.setsockopt, []uint64{3, 263, 18}, allowed},
			{"setsockopt with option 20 of SOL_SOCKET, SO_RCVTIMEO", numbers.architecture, numbers.setsockopt, []uint64{3, 1, 20}, allowed},
			{"getsockopt with PACKET_QDISC_BYPASS", numbers.architecture, numbers.getsockopt, []uint64{3, 263, 20}, allowed},
			{"io_uring_setup", numbers.architecture, 425, nil, notPermitted},
			{"setsockopt of the other architecture", numbers.other, numbers.setsockopt, []uint64{3, 263, 20}, killed},
		} {
			if result := filterResult(t, filter, call.architecture, call.number, call.arguments...); result != call.expected {
				t.Errorf("%s: %s gave %#x in place of %#x", name, call.description, result, call.expected)
			}
		}
	}
}

func TestLaunchRefusesThePacketBypassOptionToAProcessThatHoldsAPacketSocket(t *testing.T) {
	for settings, expected := range map[string]string{
		`{"allowed_sockets": ["unix", "packet:ipv4"]}`: "operation not permitted\n",
		`{"holds_packet_socket": true}`:                "operation not permitted\n",
		`{"allowed_sockets": ["unix"]}`:                "operation not supported\n",
	} {
		if output, err := launchedOutput(t, settings, "test-command", "set-packet-bypass"); err != nil || output != expected {
			t.Errorf("under %s the option gave %q %v in place of %q", settings, output, err, expected)
		}
	}
}

// The test runs again in a network namespace of its own, whose loopback interface carries its packets.
func TestPassedPacketSocketReceivesTheDatagramsToItsPortAloneAndKeepsItsFilter(t *testing.T) {
	if os.Getenv("PACKET_SOCKET_TEST") == "" {
		if os.Getuid() != 0 {
			t.Skip("a new network namespace takes user 0")
		}
		command := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
		command.Env = append(os.Environ(), "PACKET_SOCKET_TEST=1")
		command.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, output)
		}
		return
	}
	internet, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err == nil {
		err = loopback.BringUp(internet)
		syscall.Close(internet)
	}
	if err != nil {
		t.Fatal(err)
	}
	file, err := udpPacketSocket(68)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	socket := int(file.Fd())
	if err := syscall.SetsockoptTimeval(socket, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Usec: 200000}); err != nil {
		t.Fatal(err)
	}
	send := func(port int, payload string) {
		connection, err := net.Dial("udp4", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			t.Fatal(err)
		}
		defer connection.Close()
		if _, err := connection.Write([]byte(payload)); err != nil {
			t.Fatal(err)
		}
	}
	// received returns the IP protocol, the destination port, and the payload of each packet that the socket holds,
	// each one once.
	received := func() []string {
		var packets []string
		for buffer := make([]byte, 1500); ; {
			length, _, err := syscall.Recvfrom(socket, buffer, 0)
			if err != nil {
				return packets
			}
			header := int(buffer[0]&0xf) * 4
			packet := fmt.Sprintf("protocol %d to port %d: %s", buffer[9], binary.BigEndian.Uint16(buffer[header+2:]), buffer[header+8:length])
			if !slices.Contains(packets, packet) {
				packets = append(packets, packet)
			}
		}
	}
	bind := func(protocol uint16, index int) {
		if err := syscall.Bind(socket, &syscall.SockaddrLinklayer{Protocol: protocol>>8 | protocol<<8, Ifindex: index}); err != nil {
			t.Fatal(err)
		}
	}
	send(68, "before the bind")
	if packets := received(); len(packets) != 0 {
		t.Errorf("before its bind the socket received %q", packets)
	}
	interfaceOfLoopback, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	// A connection request to TCP port 68 is an IPv4 packet whose port the filter would match as UDP.
	sendEach := func(payload string) {
		send(67, payload)
		send(68, payload)
		if connection, err := net.Dial("tcp4", "127.0.0.1:68"); err == nil {
			connection.Close()
		}
	}
	bind(syscall.ETH_P_IP, interfaceOfLoopback.Index)
	sendEach("under IPv4")
	if packets := received(); !slices.Equal(packets, []string{"protocol 17 to port 68: under IPv4"}) {
		t.Errorf("bound to IPv4 the socket received %q", packets)
	}
	// A bind to ETH_P_ALL and interface 0 asks for every frame of every interface.
	bind(syscall.ETH_P_ALL, 0)
	sendEach("under every protocol")
	if packets := received(); !slices.Equal(packets, []string{"protocol 17 to port 68: under every protocol"}) {
		t.Errorf("bound to every protocol the socket received %q", packets)
	}
	passEverything := []syscall.SockFilter{{Code: 0x06, K: 0xffffffff}}
	program := syscall.SockFprog{Len: 1, Filter: &passEverything[0]}
	_, _, errAttach := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(socket), syscall.SOL_SOCKET, syscall.SO_ATTACH_FILTER, uintptr(unsafe.Pointer(&program)), unsafe.Sizeof(program), 0)
	for change, err := range map[string]error{
		"another filter":      errAttach,
		"the filter's detach": syscall.SetsockoptInt(socket, syscall.SOL_SOCKET, syscall.SO_DETACH_FILTER, 0),
		"the filter's unlock": syscall.SetsockoptInt(socket, syscall.SOL_SOCKET, 44, 0),
	} {
		if err != syscall.EPERM {
			t.Errorf("%s gave %v", change, err)
		}
	}
}
