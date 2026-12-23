// This program's "sync" command alone calls sync_file_range, and its other command alone calls getppid. It
// picks the command's function in a switch and calls it afterwards.
package main

import (
	"os"
	"syscall"
)

func syncFile() { syscall.SyncFileRange(0, 0, 0, 0) }

func readParent() { syscall.Getppid() }

func main() {
	var run func()
	switch os.Args[1] {
	case "sync":
		run = syncFile
	default:
		run = readParent
	}
	run()
}
