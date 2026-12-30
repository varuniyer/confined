// The program gives pushed to the bodiless function of the declaration package, whose call alone runs it.
package main

import (
	"syscall"
	_ "unsafe"

	"confined/generator/go-system-calls/testdata/pushed-function/declaration"
)

//go:linkname pushed confined/generator/go-system-calls/testdata/pushed-function/declaration.declared
func pushed() { syscall.Getppid() }

func main() {
	declaration.Call()
}
