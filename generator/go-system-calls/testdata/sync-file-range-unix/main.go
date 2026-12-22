// This program calls sync_file_range through golang.org/x/sys/unix, so both packages' names load.
package main

import "golang.org/x/sys/unix"

func main() {
	unix.SyncFileRange(0, 0, 0, 0)
}
