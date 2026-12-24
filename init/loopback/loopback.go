// Package loopback brings up the loopback interface of a network namespace.
package loopback

import (
	"syscall"
	"unsafe"
)

// BringUp sets IFF_UP on lo with SIOCSIFFLAGS on a socket of the namespace.
func BringUp(socket int) error {
	// The request is an ifreq that names lo and sets IFF_UP.
	request := [40]byte{'l', 'o', 16: 1}
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(socket), syscall.SIOCSIFFLAGS, uintptr(unsafe.Pointer(&request))); errno != 0 {
		return errno
	}
	return nil
}
