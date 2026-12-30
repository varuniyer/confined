package main

import (
	"slices"
	"syscall"
)

// stackedFilter returns a seccomp program that runs the rules on a call of the architecture and passes a call
// that every rule leaves unanswered. The kernel takes the strictest answer of a process's filters.
func stackedFilter(callNumbers architectureNumbers, rules ...syscall.SockFilter) []syscall.SockFilter {
	return append(append(append(filterPrologue(callNumbers), refuseX32...), rules...), allow)
}

// packetBypassFilter refuses setsockopt with the option PACKET_QDISC_BYPASS (20) of the level SOL_PACKET (263),
// under which the packets of a packet socket leave past the queueing discipline, where the packet filter runs.
// It also refuses io_uring_setup, whose rings set socket options past seccomp.
func packetBypassFilter(callNumbers architectureNumbers) []syscall.SockFilter {
	return stackedFilter(callNumbers,
		syscall.SockFilter{Code: jumpEqual, Jf: 1, K: refusedCalls[slices.IndexFunc(refusedCalls, func(refused refusedCall) bool { return refused.name == "io_uring_setup" })].numbers[callNumbers.architecture]},
		refuse,
		syscall.SockFilter{Code: jumpEqual, Jf: 5, K: callNumbers.setsockopt},
		syscall.SockFilter{Code: loadWord, K: 24},
		syscall.SockFilter{Code: jumpEqual, Jf: 3, K: 263},
		syscall.SockFilter{Code: loadWord, K: 32},
		syscall.SockFilter{Code: jumpEqual, Jf: 1, K: 20},
		refuse)
}

// otherProcessLimitsFilter refuses prlimit64 with a pid other than 0, which names the calling process. Landlock
// and the no-new-privileges setting leave a process open to the limits of another one of its user.
func otherProcessLimitsFilter(callNumbers architectureNumbers) []syscall.SockFilter {
	return stackedFilter(callNumbers,
		syscall.SockFilter{Code: jumpEqual, Jf: 3, K: callNumbers.prlimit64},
		syscall.SockFilter{Code: loadWord, K: 16},
		syscall.SockFilter{Code: jumpEqual, Jt: 1, K: 0},
		refuse)
}
