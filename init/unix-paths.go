package main

import (
	"fmt"
	"os"
	"syscall"
)

// resolveUnix is LANDLOCK_ACCESS_FS_RESOLVE_UNIX, which governs connecting and sending to a Unix socket by its
// path, where the socket was made outside the domain. Version 9 of Landlock defines it.
const resolveUnix = 1 << 16

// landlockVersion asks landlock_create_ruleset for the version of the kernel's Landlock.
func landlockVersion() (uintptr, syscall.Errno) {
	version, _, errno := syscall.Syscall(444, 0, 0, 1)
	return version, errno
}

// socketPathAccess returns the access that the domain handles for Unix sockets, under the kernel's version of
// Landlock. Without connect_unix_paths, an older kernel leaves a process with a path list the sockets in its root.
func socketPathAccess(connectPaths *[]string, restrictsFiles bool, version int) (uint64, error) {
	if connectPaths == nil {
		if restrictsFiles && version >= 9 {
			return resolveUnix, nil
		}
		return 0, nil
	}
	if version < 9 {
		return 0, fmt.Errorf("connect_unix_paths takes version 9 of Landlock, and the kernel has version %d", version)
	}
	// A server makes its socket's file anew at each start, so a rule on the file would lapse.
	for _, path := range *connectPaths {
		information, err := os.Stat(path)
		if err != nil {
			return 0, err
		}
		if !information.IsDir() {
			return 0, fmt.Errorf("connect_unix_paths lists directories, unlike %s", path)
		}
	}
	return resolveUnix, nil
}
