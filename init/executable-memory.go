package main

import "syscall"

// PR_SET_MDWE refuses new executable memory that is writable or was so. NO_INHERIT, which Linux 6.6 added, keeps
// that refusal from the children of the process.
const prSetMDWE, prGetMDWE, refuseExecGain, noInherit = 65, 66, 1, 2

// executeNewInitName is the name under which PID 1 executes itself to start the new_init of a switch_root step.
const executeNewInitName = "execute_new_init"

// setMDWE and inheritedMDWE pass six words, because the kernel refuses a prctl whose unused words are other than 0.
func setMDWE(flags uintptr) syscall.Errno {
	_, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL, prSetMDWE, flags, 0, 0, 0, 0)
	return errno
}

// inheritedMDWE reports whether the process holds the flag that its children keep.
func inheritedMDWE() (bool, error) {
	flags, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL, prGetMDWE, 0, 0, 0, 0, 0)
	if errno != 0 {
		return false, errno
	}
	return flags&(refuseExecGain|noInherit) == refuseExecGain, nil
}
