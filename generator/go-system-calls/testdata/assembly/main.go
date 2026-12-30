// Assembly alone calls named, which its block names, and passed, which it takes as an argument. Only passed has
// its type.
package main

import "syscall"

type marker struct{}

func call()

func callArgument(function func(marker))

func named() { syscall.Getppid() }

func passed(marker) { syscall.SyncFileRange(0, 0, 0, 0) }

func main() {
	call()
	callArgument(passed)
}
