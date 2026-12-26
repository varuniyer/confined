// The program makes system calls that the analysis leaves unclassified: one through os, one of its own,
// one whose number it computes, one through a function value, and one that x/sys/unix links to.
package main

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func call(function func(uintptr, uintptr, uintptr, uintptr) (uintptr, uintptr, syscall.Errno)) {
	function(syscall.SYS_SYNC, 0, 0, 0)
}

func main() {
	os.Rename("/etc/first", "/etc/second")
	syscall.Syscall(syscall.SYS_SOCKET, syscall.AF_INET, syscall.SOCK_STREAM, 0)
	syscall.Syscall(uintptr(len(os.Args)), 0, 0, 0)
	call(syscall.Syscall)
	unix.Prlimit(1, unix.RLIMIT_NOFILE, &unix.Rlimit{}, nil)
}
