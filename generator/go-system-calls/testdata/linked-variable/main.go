// The program stores parent in a variable that a //go:linkname shares with the declaration package, which alone
// calls what the variable holds, under a type of its own.
package main

import (
	"syscall"
	_ "unsafe"

	"confined/generator/go-system-calls/testdata/linked-variable/declaration"
)

type marker struct{}

//go:linkname stored confined/generator/go-system-calls/testdata/linked-variable/declaration.called
var stored = parent

func parent(marker) { syscall.Getppid() }

func main() {
	declaration.Call()
}
