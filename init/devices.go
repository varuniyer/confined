package main

import (
	"confined/init/stream-links"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// defaultSettings changes what a service or a run_command step gets without asking. Devices lists what its
// private /dev holds beside the harmless devices, and DisabledDefaults names the defaults that it goes without.
type defaultSettings struct {
	Devices          *[]string `json:"devices"`
	DisabledDefaults *[]string `json:"disabled_defaults"`
}

// defaultNames holds each name that disabled_defaults takes.
var defaultNames []string

var (
	systemCallFilterDefault = defaultName("system_call_filter")
	protectedPathsDefault   = defaultName("protected_paths")
	privateDevicesDefault   = defaultName("private_devices")
	metadataBlockDefault    = defaultName("metadata_block")

	executableMappingBlockDefault  = defaultName("executable_mapping_block")
	otherProcessLimitsBlockDefault = defaultName("other_process_limits_block")

	writableExecutableMemoryBlockDefault = defaultName("writable_executable_memory_block")
	otherProcessSchedulingBlockDefault   = defaultName("other_process_scheduling_block")
)

func defaultName(name string) string {
	defaultNames = append(defaultNames, name)
	return name
}

func (settings defaultSettings) disabled(name string) bool {
	return settings.DisabledDefaults != nil && slices.Contains(*settings.DisabledDefaults, name)
}

// listedDevices returns the entries of devices, which holds none when the setting is absent.
func (settings defaultSettings) listedDevices() []string {
	if settings.Devices == nil {
		return nil
	}
	return *settings.Devices
}

func (settings defaultSettings) refusal() error {
	if settings.DisabledDefaults != nil {
		for _, name := range *settings.DisabledDefaults {
			if !slices.Contains(defaultNames, name) {
				return fmt.Errorf("disabled_defaults takes %s, unlike %q", strings.Join(defaultNames, ", "), name)
			}
		}
	}
	// The filter of executable_mapping_block refuses every new executable mapping, so a program that writes its
	// own code goes without both.
	if settings.disabled(writableExecutableMemoryBlockDefault) && !settings.disabled(executableMappingBlockDefault) {
		return fmt.Errorf("disabled_defaults takes %s beside %s alone", writableExecutableMemoryBlockDefault, executableMappingBlockDefault)
	}
	for _, device := range settings.listedDevices() {
		if !strings.HasPrefix(device, "/dev/") || filepath.Clean(device) != device {
			return fmt.Errorf("the device %q is other than an absolute path below /dev without '.', '..', and a doubled or last slash", device)
		}
	}
	return nil
}

// openDevices opens the machine's harmless devices, where it holds them, and each of the listed ones. A caller
// opens them ahead of the mount of the new /dev, which hides the machine's.
func openDevices(listed []string) ([]tree, error) {
	var trees []tree
	harmless := []string{"/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom", "/dev/tty"}
	for index, device := range append(harmless, listed...) {
		opened, err := openTree(device, true)
		if errors.Is(err, fs.ErrNotExist) && index < len(harmless) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", device, err)
		}
		trees = append(trees, opened)
	}
	return trees, nil
}

// mountDevices gives /dev a filesystem of its own with the devices.
func mountDevices(openedDevices []tree) error {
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
	if err := streamlinks.Make(); err != nil {
		return err
	}
	if err := os.Symlink("pts/ptmx", "/dev/ptmx"); err != nil {
		return err
	}
	for _, device := range openedDevices {
		if err := device.moveTo(device.path); err != nil {
			return err
		}
	}
	return nil
}

// These addresses give a machine's credentials to whoever asks: the instance metadata service of the clouds over
// IPv4 and, on AWS and Google Cloud, over IPv6, and the credential endpoints of Amazon ECS and EKS.
var metadataAddresses = []netip.Addr{
	netip.MustParseAddr("169.254.169.254"), netip.MustParseAddr("169.254.170.2"), netip.MustParseAddr("169.254.170.23"),
	netip.MustParseAddr("fd00:ec2::254"), netip.MustParseAddr("fd00:ec2::23"), netip.MustParseAddr("fd20:ce::254"),
}
