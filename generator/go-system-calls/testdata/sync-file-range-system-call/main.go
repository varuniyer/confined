// This program calls sync_file_range through the standard library's syscall package alone.
package main

import "syscall"

func main() {
	syscall.SyncFileRange(0, 0, 0, 0)
}
