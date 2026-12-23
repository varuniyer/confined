// The program opens one device through a closure and a function passed to sync.Once, makes one ioctl request
// on it, and holds a branch that a constant condition skips.
package main

import (
	"sync"
	"syscall"
)

const debugging = false

func main() {
	var once, other sync.Once
	path := "/dev/" + "example"
	once.Do(func() {
		descriptor, err := syscall.Open(path, syscall.O_RDWR, 0)
		if err == nil {
			syscall.Syscall(syscall.SYS_IOCTL, uintptr(descriptor), 0x5401, 0)
		}
	})
	other.Do(func() {})
	if debugging {
		syscall.Open("/etc/debug", syscall.O_RDONLY, 0)
	}
}
