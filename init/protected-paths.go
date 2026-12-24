package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// needsProtectedPaths reports whether a process of these capabilities gets the protected paths, which takes an
// init of user 0.
func needsProtectedPaths(capabilityBits uint64) bool {
	return privileged && capabilityBits&sysAdmin == 0
}

// User 0 writes most kernel settings without a capability, and kernel.core_pattern names a command that the
// kernel runs outside every namespace.
var readOnlyPaths = []string{"/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger", "/sys"}

var maskedPaths = []string{
	"/proc/acpi", "/proc/asound", "/proc/interrupts", "/proc/kcore", "/proc/keys", "/proc/latency_stats", "/proc/sched_debug",
	"/proc/scsi", "/proc/timer_list", "/proc/timer_stats", "/sys/devices/virtual/powercap", "/sys/firmware", "/sys/fs/bpf",
	"/sys/fs/pstore", "/sys/kernel/debug", "/sys/kernel/security", "/sys/kernel/tracing",
}

// protectPaths makes each of readOnlyPaths read-only, with the filesystems below it, and covers each of
// maskedPaths, a file with /dev/null and a directory with an empty one. It passes over an absent path.
func protectPaths() error {
	for _, path := range readOnlyPaths {
		mounted, err := openTree(path, false)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err == nil {
			err = mounted.makeReadOnly()
		}
		if err == nil {
			err = mounted.moveTo(path)
		}
		if err != nil {
			return fmt.Errorf("making %s read-only: %w", path, err)
		}
	}
	for _, path := range maskedPaths {
		information, err := os.Stat(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err == nil && information.IsDir() {
			err = syscall.Mount("tmpfs", path, "tmpfs", syscall.MS_RDONLY|syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, "")
		} else if err == nil {
			err = syscall.Mount("/dev/null", path, "", syscall.MS_BIND, "")
		}
		if err != nil {
			return fmt.Errorf("masking %s: %w", path, err)
		}
	}
	return nil
}
