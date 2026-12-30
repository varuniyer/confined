// The program calls parent only through the pointer that unsafe.SliceData returns for the slice that holds it.
// Only parent has its type.
package main

import (
	"syscall"
	"unsafe"
)

type marker struct{}

func parent(marker) { syscall.Getppid() }

func main() {
	held := []func(marker){parent}
	(*unsafe.SliceData(held))(marker{})
}
