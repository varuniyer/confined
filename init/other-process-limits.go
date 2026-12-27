package main

import "syscall"

// otherProcessLimitsFilter refuses prlimit64 with a pid other than 0, which names the calling process. Landlock
// and the no-new-privileges setting leave a process open to the limits of another one of its user.
func otherProcessLimitsFilter(callNumbers architectureNumbers) []syscall.SockFilter {
	return append(append(filterPrologue(callNumbers), refuseX32...),
		syscall.SockFilter{Code: jumpEqual, Jf: 3, K: callNumbers.prlimit64},
		syscall.SockFilter{Code: loadWord, K: 16},
		syscall.SockFilter{Code: jumpEqual, Jt: 1, K: 0},
		refuse,
		allow)
}
