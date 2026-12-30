// The program calls option only through memory that it reads by an unsafe.Pointer, so the analysis knows of the
// call and of none of its arguments.
package main

import (
	"os"
	"syscall"
	"unsafe"
)

func option(number uintptr) {
	syscall.Getppid()
	syscall.RawSyscall(syscall.SYS_PRCTL, number, 0, 0)
}

func main() {
	held := option
	(*(*func(uintptr))(unsafe.Pointer(&held)))(uintptr(len(os.Args)))
}
