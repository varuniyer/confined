package main

import "syscall"

// stackedFilter returns a seccomp program that runs the rules on a call of the architecture and passes a call
// that every rule leaves unanswered. The kernel takes the strictest answer of a process's filters.
func stackedFilter(callNumbers architectureNumbers, rules ...syscall.SockFilter) []syscall.SockFilter {
	return append(append(append(filterPrologue(callNumbers), refuseX32...), rules...), allow)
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
