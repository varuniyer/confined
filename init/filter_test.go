package main

import (
	"encoding/binary"
	"runtime"
	"syscall"
	"testing"
)

// filterResult runs the seccomp program on a call as the kernel does, for the four instructions that
// systemCallFilter writes.
func filterResult(t *testing.T, filter []syscall.SockFilter, architecture, number uint32, arguments ...uint64) uint32 {
	data := make([]byte, 64)
	binary.LittleEndian.PutUint32(data[0:], number)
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
	if own := systemCallNumbers[runtime.GOARCH]; own.setns != setnsNumber || own.clone != syscall.SYS_CLONE || own.unshare != syscall.SYS_UNSHARE || own.ioctl != syscall.SYS_IOCTL ||
		own.execve != syscall.SYS_EXECVE || own.write != syscall.SYS_WRITE || own.exitGroup != syscall.SYS_EXIT_GROUP {
		t.Errorf("the numbers of %s are %+v, which differ from the constants of this architecture", runtime.GOARCH, own)
	}
	const allowed, notPermitted, notImplemented = 0x7fff0000, 0x00050001, 0x00050026
	// The numbers are those of the kernel's tables for each architecture, and 39 is getpid on amd64 and umount2 on arm64.
	for name, numbers := range map[string]struct{ architecture, other, clone, clone3, unshare, setns, ioctl, execve, write, exitGroup, listed, unlisted uint32 }{
		"arm64": {0xc00000b7, 0xc000003e, 220, 435, 97, 268, 29, 221, 64, 94, 172, 39},
		"amd64": {0xc000003e, 0xc00000b7, 56, 435, 272, 308, 16, 59, 1, 231, 39, 172},
	} {
		list := []int{int(numbers.listed), int(numbers.clone), int(numbers.clone3), int(numbers.unshare), int(numbers.setns), int(numbers.ioctl)}
		for _, call := range []struct {
			description string
			list        []int
			number      uint32
			arguments   []uint64
			expected    uint32
		}{
			{"a listed call", list, numbers.listed, nil, allowed},
			{"an unlisted call", list, numbers.unlisted, nil, notPermitted},
			{"execve without a list entry", []int{0}, numbers.execve, nil, allowed},
			{"write without a list entry", []int{0}, numbers.write, nil, allowed},
			{"exit_group without a list entry", []int{0}, numbers.exitGroup, nil, allowed},
			{"a listed clone of a thread", list, numbers.clone, []uint64{0x3d0f00}, allowed},
			{"a listed clone of a process with SIGCHLD", list, numbers.clone, []uint64{17}, allowed},
			{"an unlisted clone of a thread", []int{0}, numbers.clone, []uint64{0x3d0f00}, notPermitted},
			{"a listed clone with CLONE_NEWUSER", list, numbers.clone, []uint64{0x10000000 | 17}, notPermitted},
			{"a listed clone with CLONE_NEWNET", list, numbers.clone, []uint64{0x40000000}, notPermitted},
			{"a listed clone with CLONE_NEWNS and bits above the low word", list, numbers.clone, []uint64{0xffffffff00020000}, notPermitted},
			{"a listed unshare with CLONE_FS", list, numbers.unshare, []uint64{0x200}, allowed},
			{"a listed unshare with CLONE_NEWIPC", list, numbers.unshare, []uint64{0x08000000}, notPermitted},
			{"a listed unshare with CLONE_NEWTIME", list, numbers.unshare, []uint64{0x80}, notPermitted},
			{"a listed setns", list, numbers.setns, []uint64{3, 0}, notPermitted},
			{"a listed clone3", list, numbers.clone3, nil, notImplemented},
			{"an unlisted clone3", []int{0}, numbers.clone3, nil, notImplemented},
			{"a listed ioctl with TCGETS", list, numbers.ioctl, []uint64{0, 0x5401}, allowed},
			{"a listed ioctl with TIOCSTI", list, numbers.ioctl, []uint64{0, 0x5412}, notPermitted},
			{"a listed ioctl with TIOCLINUX", list, numbers.ioctl, []uint64{0, 0x541c}, notPermitted},
			{"a listed ioctl with TIOCSTI and bits above the low word", list, numbers.ioctl, []uint64{0, 0x100005412}, notPermitted},
			{"an unlisted ioctl with TCGETS", []int{0}, numbers.ioctl, []uint64{0, 0x5401}, notPermitted},
		} {
			if result := filterResult(t, systemCallFilter(call.list, systemCallNumbers[name]), numbers.architecture, call.number, call.arguments...); result != call.expected {
				t.Errorf("%s: %s gave %#x in place of %#x", name, call.description, result, call.expected)
			}
		}
		if result := filterResult(t, systemCallFilter(list, systemCallNumbers[name]), numbers.other, numbers.listed); result != 0x80000000 {
			t.Errorf("%s: a listed call of the other architecture gave %#x", name, result)
		}
	}
}
