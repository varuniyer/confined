// The program stores parent behind a pointer of one struct type and calls it through another struct type of the
// same layout, which it reaches by an unsafe.Pointer. Only parent has its type.
package main

import (
	"syscall"
	"unsafe"
)

type marker struct{}

type stored struct {
	inner *struct{ stored func(marker) }
}

type called struct {
	inner *struct{ called func(marker) }
}

func parent(marker) { syscall.Getppid() }

func main() {
	holder := stored{&struct{ stored func(marker) }{parent}}
	(*called)(unsafe.Pointer(&holder)).inner.called(marker{})
}
