package main

import (
	"encoding/binary"
	"runtime"
	"syscall"
	"testing"
)

// filterResult runs the seccomp program on a call as the kernel does, for the five instructions that
// systemCallFilter writes.
func filterResult(t *testing.T, filter []syscall.SockFilter, architecture, systemCallNumber uint32, arguments ...uint64) uint32 {
	data := make([]byte, 64)
	binary.LittleEndian.PutUint32(data[0:], systemCallNumber)
	binary.LittleEndian.PutUint32(data[4:], architecture)
	for index, argument := range arguments {
		binary.LittleEndian.PutUint64(data[16+8*index:], argument)
	}
	var accumulator uint32
	for position := 0; position < len(filter); position++ {
		instruction := filter[position]
		switch instruction.Code {
		case 0x20:
			accumulator = binary.LittleEndian.Uint32(data[instruction.K:])
		case 0x54:
			accumulator &= instruction.K
		case 0x15, 0x45:
			if instruction.Code == 0x15 && accumulator == instruction.K || instruction.Code == 0x45 && accumulator&instruction.K != 0 {
				position += int(instruction.Jt)
			} else {
				position += int(instruction.Jf)
			}
		case 0x06:
			return instruction.K
		default:
			t.Fatalf("instruction %d has the code %#x", position, instruction.Code)
		}
	}
	t.Fatal("the program ended without a result")
	return 0
}

func TestSystemCallFilter(t *testing.T) {
	if own := systemCallNumbers[runtime.GOARCH]; own.setns != setnsNumber || own.clone != syscall.SYS_CLONE || own.unshare != syscall.SYS_UNSHARE || own.ioctl != syscall.SYS_IOCTL || own.socket != syscall.SYS_SOCKET ||
		own.execve != syscall.SYS_EXECVE || own.write != syscall.SYS_WRITE || own.exitGroup != syscall.SYS_EXIT_GROUP {
		t.Errorf("the numbers of %s are %+v, which differ from the constants of this architecture", runtime.GOARCH, own)
	}
	const allowed, notPermitted, notImplemented = 0x7fff0000, 0x00050001, 0x00050026
	// The numbers are those of the kernel's tables for each architecture, and 39 is getpid on amd64 and umount2 on arm64.
	for name, callNumbers := range map[string]struct{ architecture, other, clone, clone3, unshare, setns, ioctl, execve, write, exitGroup, listed, unlisted uint32 }{
		"arm64": {0xc00000b7, 0xc000003e, 220, 435, 97, 268, 29, 221, 64, 94, 172, 39},
		"amd64": {0xc000003e, 0xc00000b7, 56, 435, 272, 308, 16, 59, 1, 231, 39, 172},
	} {
		list := []int{int(callNumbers.listed), int(callNumbers.clone), int(callNumbers.clone3), int(callNumbers.unshare), int(callNumbers.setns), int(callNumbers.ioctl)}
		for _, call := range []struct {
			description      string
			list             []int
			systemCallNumber uint32
			arguments        []uint64
			expected         uint32
		}{
			{"a listed call", list, callNumbers.listed, nil, allowed},
			{"an unlisted call", list, callNumbers.unlisted, nil, notPermitted},
			{"execve without a list entry", []int{0}, callNumbers.execve, nil, allowed},
			{"write without a list entry", []int{0}, callNumbers.write, nil, allowed},
			{"exit_group without a list entry", []int{0}, callNumbers.exitGroup, nil, allowed},
			{"a listed clone of a thread", list, callNumbers.clone, []uint64{0x3d0f00}, allowed},
			{"a listed clone of a process with SIGCHLD", list, callNumbers.clone, []uint64{17}, allowed},
			{"an unlisted clone of a thread", []int{0}, callNumbers.clone, []uint64{0x3d0f00}, notPermitted},
			{"a listed clone with CLONE_NEWUSER", list, callNumbers.clone, []uint64{0x10000000 | 17}, notPermitted},
			{"a listed clone with CLONE_NEWNET", list, callNumbers.clone, []uint64{0x40000000}, notPermitted},
			{"a listed clone with CLONE_NEWNS and bits above the low word", list, callNumbers.clone, []uint64{0xffffffff00020000}, notPermitted},
			{"a listed unshare with CLONE_FS", list, callNumbers.unshare, []uint64{0x200}, allowed},
			{"a listed unshare with CLONE_NEWIPC", list, callNumbers.unshare, []uint64{0x08000000}, notPermitted},
			{"a listed unshare with CLONE_NEWTIME", list, callNumbers.unshare, []uint64{0x80}, notPermitted},
			{"a listed setns", list, callNumbers.setns, []uint64{3, 0}, notPermitted},
			{"a listed clone3", list, callNumbers.clone3, nil, notImplemented},
			{"an unlisted clone3", []int{0}, callNumbers.clone3, nil, notImplemented},
			{"a listed ioctl with TCGETS", list, callNumbers.ioctl, []uint64{0, 0x5401}, allowed},
			{"a listed ioctl with TIOCSTI", list, callNumbers.ioctl, []uint64{0, 0x5412}, notPermitted},
			{"a listed ioctl with TIOCLINUX", list, callNumbers.ioctl, []uint64{0, 0x541c}, notPermitted},
			{"a listed ioctl with TIOCSTI and bits above the low word", list, callNumbers.ioctl, []uint64{0, 0x100005412}, notPermitted},
			{"an unlisted ioctl with TCGETS", []int{0}, callNumbers.ioctl, []uint64{0, 0x5401}, notPermitted},
		} {
			if result := filterResult(t, systemCallFilter(&call.list, nil, systemCallNumbers[name]), callNumbers.architecture, call.systemCallNumber, call.arguments...); result != call.expected {
				t.Errorf("%s: %s gave %#x in place of %#x", name, call.description, result, call.expected)
			}
		}
		if result := filterResult(t, systemCallFilter(&list, nil, systemCallNumbers[name]), callNumbers.other, callNumbers.listed); result != 0x80000000 {
			t.Errorf("%s: a listed call of the other architecture gave %#x", name, result)
		}
	}
}

// Each call is socket with a family, a type with its flags, and a protocol.
func TestSystemCallFilterChecksTheSocketThatACallAsksFor(t *testing.T) {
	const allowed, notPermitted = 0x7fff0000, 0x00050001
	callNumbers := systemCallNumbers[runtime.GOARCH]
	list := []int{int(callNumbers.socket)}
	sockets := []string{"unix", "tcp4", "udp6"}
	for _, call := range []struct {
		description                  string
		list                         []int
		sockets                      []string
		family, socketType, protocol uint64
		expected                     uint32
	}{
		{"a Unix stream", list, sockets, syscall.AF_UNIX, syscall.SOCK_STREAM, 0, allowed},
		{"a Unix datagram", list, sockets, syscall.AF_UNIX, syscall.SOCK_DGRAM, 0, allowed},
		{"TCP over IPv4 with flags", list, sockets, syscall.AF_INET, syscall.SOCK_STREAM | syscall.SOCK_CLOEXEC | syscall.SOCK_NONBLOCK, syscall.IPPROTO_TCP, allowed},
		{"TCP over IPv4 by the default protocol", list, sockets, syscall.AF_INET, syscall.SOCK_STREAM, 0, allowed},
		{"MPTCP over IPv4", list, sockets, syscall.AF_INET, syscall.SOCK_STREAM, 262, notPermitted},
		{"an ICMP datagram over IPv4", list, sockets, syscall.AF_INET, syscall.SOCK_DGRAM, syscall.IPPROTO_ICMP, notPermitted},
		{"UDP over IPv4", list, sockets, syscall.AF_INET, syscall.SOCK_DGRAM, 0, notPermitted},
		{"a raw IPv4 socket", list, sockets, syscall.AF_INET, syscall.SOCK_RAW, 0, notPermitted},
		{"TCP over IPv6", list, sockets, syscall.AF_INET6, syscall.SOCK_STREAM, 0, notPermitted},
		{"UDP over IPv6", list, sockets, syscall.AF_INET6, syscall.SOCK_DGRAM, syscall.IPPROTO_UDP, allowed},
		{"a netlink socket", list, sockets, syscall.AF_NETLINK, syscall.SOCK_RAW, 0, notPermitted},
		{"a packet socket", list, sockets, syscall.AF_PACKET, syscall.SOCK_RAW, 0, notPermitted},
		{"a Unix stream under an empty list", list, []string{}, syscall.AF_UNIX, syscall.SOCK_STREAM, 0, notPermitted},
		{"a Unix stream without socket in the call list", []int{0}, sockets, syscall.AF_UNIX, syscall.SOCK_STREAM, 0, notPermitted},
	} {
		filter := systemCallFilter(&call.list, &call.sockets, callNumbers)
		if result := filterResult(t, filter, callNumbers.architecture, callNumbers.socket, call.family, call.socketType, call.protocol); result != call.expected {
			t.Errorf("%s gave %#x in place of %#x", call.description, result, call.expected)
		}
	}
}

// A filter without a call list refuses bpf and the calls that make a socket past the socket rule, and passes the rest.
func TestSystemCallFilterWithoutACallList(t *testing.T) {
	const allowed, notPermitted = 0x7fff0000, 0x00050001
	callNumbers := systemCallNumbers[runtime.GOARCH]
	filter := systemCallFilter(nil, &[]string{"unix"}, callNumbers)
	for _, call := range []struct {
		description string
		number      uint32
		family      uint64
		expected    uint32
	}{
		{"a Unix socket", callNumbers.socket, syscall.AF_UNIX, allowed},
		{"an IPv4 socket", callNumbers.socket, syscall.AF_INET, notPermitted},
		{"io_uring_setup", 425, 0, notPermitted},
		{"bpf", callNumbers.bpf, 0, notPermitted},
		{"an x32 call", 0x40000000 | callNumbers.socket, syscall.AF_UNIX, notPermitted},
		{"clone3", callNumbers.clone3, 0, allowed},
	} {
		if result := filterResult(t, filter, callNumbers.architecture, call.number, call.family, syscall.SOCK_STREAM, 0); result != call.expected {
			t.Errorf("%s gave %#x in place of %#x", call.description, result, call.expected)
		}
	}
}
