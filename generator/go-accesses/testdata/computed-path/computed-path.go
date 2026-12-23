// The program opens a path that its argument names.
package main

import (
	"os"
	"syscall"
)

func main() {
	syscall.Open(os.Args[1], syscall.O_RDONLY, 0)
}
