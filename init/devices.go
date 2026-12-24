package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// defaultSettings changes what a service or a run_command step gets without asking. Devices lists what its
// private /dev holds beside the harmless devices.
type defaultSettings struct {
	Devices *[]string `json:"devices"`
}

// listedDevices returns the entries of devices, which holds none when the setting is absent.
func (settings defaultSettings) listedDevices() []string {
	if settings.Devices == nil {
		return nil
	}
	return *settings.Devices
}

func (settings defaultSettings) refusal() error {
	for _, device := range settings.listedDevices() {
		if !strings.HasPrefix(device, "/dev/") || filepath.Clean(device) != device {
			return fmt.Errorf("the device %q is other than an absolute path below /dev without '.', '..', and a doubled or last slash", device)
		}
	}
	return nil
}

// mountDevices gives /dev a filesystem of its own with the harmless devices and the listed ones. It opens
// them before the mount, which hides the machine's.
func mountDevices(listed []string) error {
	var trees []tree
	harmless := []string{"/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom", "/dev/tty"}
	for index, device := range append(harmless, listed...) {
		opened, err := openTree(device, true)
		if errors.Is(err, fs.ErrNotExist) && index < len(harmless) {
			continue
		}
		if err != nil {
			return fmt.Errorf("%s: %w", device, err)
		}
		trees = append(trees, opened)
	}
	if err := syscall.Mount("tmpfs", "/dev", "tmpfs", syscall.MS_NOSUID|syscall.MS_NOEXEC, "mode=755,size=65536k"); err != nil {
		return fmt.Errorf("mounting /dev: %w", err)
	}
	for _, mounted := range []struct {
		target, filesystem, options string
		flags                       uintptr
	}{
		{"/dev/pts", "devpts", "newinstance,ptmxmode=0666,mode=0620", syscall.MS_NOSUID | syscall.MS_NOEXEC},
		{"/dev/shm", "tmpfs", "mode=1777,size=65536k", syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC},
	} {
		if err := os.Mkdir(mounted.target, 0o755); err != nil {
			return err
		}
		if err := syscall.Mount(mounted.filesystem, mounted.target, mounted.filesystem, mounted.flags, mounted.options); err != nil {
			return fmt.Errorf("mounting %s: %w", mounted.target, err)
		}
	}
	for name, target := range map[string]string{"fd": "/proc/self/fd", "stdin": "/proc/self/fd/0", "stdout": "/proc/self/fd/1", "stderr": "/proc/self/fd/2", "ptmx": "pts/ptmx"} {
		if err := os.Symlink(target, "/dev/"+name); err != nil {
			return err
		}
	}
	for _, device := range trees {
		if err := device.moveTo(device.path); err != nil {
			return err
		}
	}
	return nil
}
