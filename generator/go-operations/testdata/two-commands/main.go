// This program's "sync" command alone calls sync_file_range, from a function literal, and each other
// run of the program calls getppid.
package main

import (
	"os"
	"syscall"
)

func syncCommand() {
	func() { syscall.SyncFileRange(0, 0, 0, 0) }()
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "sync" {
		syncCommand()
		return
	}
	syscall.Getppid()
}
