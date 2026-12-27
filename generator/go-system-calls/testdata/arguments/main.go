// The program passes limited calls their arguments in the ways that the analysis follows, and in one that it
// cannot.
package main

import (
	"os"
	"syscall"
)

const getDumpable, getKeepCaps = 3, 7

func prctl(option, extra uintptr) { syscall.RawSyscall(syscall.SYS_PRCTL, option|extra, 0, 0) }

func setOption(level, name int) { syscall.SetsockoptInt(3, level, name, 1) }

func optionNamed(name int) { syscall.SetsockoptInt(3, syscall.SOL_SOCKET, name, 1) }

func main() {
	prctl(getDumpable, 0)
	// The function value pairs the option with the call that passes it.
	call := prctl
	call(getKeepCaps, 0)
	setOption(syscall.IPPROTO_TCP, syscall.TCP_NODELAY)
	setOption(syscall.SOL_SOCKET, syscall.SO_KEEPALIVE)
	// The option's name comes from the run, so its level alone is derived.
	optionNamed(len(os.Args))
	// The advice is computed, so it stays free.
	syscall.RawSyscall(syscall.SYS_MADVISE, 0, 0, uintptr(len(os.Args)))
	prot := syscall.PROT_READ
	if len(os.Args) > 1 {
		prot |= syscall.PROT_WRITE
	}
	syscall.RawSyscall(syscall.SYS_MPROTECT, 0, 0, uintptr(prot))
}
