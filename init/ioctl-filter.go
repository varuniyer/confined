package main

import (
	"slices"
	"syscall"
	"unsafe"
)

// The codes of the classic BPF instructions of a seccomp filter. The return value 0x00050000 is
// SECCOMP_RET_ERRNO, which fails the call with the error in its low bits.
const loadWord, jumpEqual, returnValue, failWith = 0x20, 0x15, 0x06, 0x00050000

var (
	// An x32 call has bit 30 in its number, and its ioctl is another number.
	refuseX32 = []syscall.SockFilter{{Code: 0x45, Jf: 1, K: 0x40000000}, refuse}

	allow  = syscall.SockFilter{Code: returnValue, K: 0x7fff0000} // SECCOMP_RET_ALLOW
	refuse = syscall.SockFilter{Code: returnValue, K: failWith | uint32(syscall.EPERM)}
)

// A number names a call of one architecture alone, so the check of the architecture precedes every rule.
func filterPrologue(callNumbers architectureNumbers) []syscall.SockFilter {
	return []syscall.SockFilter{
		{Code: loadWord, K: 4},
		{Code: jumpEqual, Jt: 1, K: callNumbers.architecture},
		{Code: returnValue, K: 0x80000000}, // SECCOMP_RET_KILL_PROCESS
		{Code: loadWord, K: 0},
	}
}

// TIOCSTI and TIOCLINUX put input into a terminal.
var terminalInputRequests = []uint32{0x5412, 0x541c}

// ioctlFilter returns the seccomp program of allowed_ioctls, which runs beside the other filter. It refuses every
// ioctl outside the list, TIOCSTI and TIOCLINUX inside it, and io_uring, whose rings send commands past seccomp.
// Each jump spans one instruction, so a list of any length fits the 8 bits of a jump.
func ioctlFilter(requests []uint32, callNumbers architectureNumbers) []syscall.SockFilter {
	filter := append(append(filterPrologue(callNumbers), refuseX32...), []syscall.SockFilter{
		{Code: jumpEqual, Jf: 1, K: refusedCalls[slices.IndexFunc(refusedCalls, func(refused refusedCall) bool { return refused.name == "io_uring_setup" })].numbers[callNumbers.architecture]},
		refuse,
		{Code: jumpEqual, Jt: 1, K: callNumbers.ioctl},
		allow,
		{Code: loadWord, K: 24},
	}...)
	for _, request := range requests {
		if !slices.Contains(terminalInputRequests, request) {
			filter = append(filter, syscall.SockFilter{Code: jumpEqual, Jf: 1, K: request}, allow)
		}
	}
	return append(filter, refuse)
}

// installFilter applies the program to the calling thread.
func installFilter(filter []syscall.SockFilter) error {
	if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, 22, 2, uintptr(unsafe.Pointer(&syscall.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}))); errno != 0 {
		return errno
	}
	return nil
}
