package main

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

var byteLimit = regexp.MustCompile(`^(max|[0-9]+[KMGTPE]?)$`)

// With these capabilities, a process passes its quota, sets it, or has files charged to another user.
var quotaEscapes = []string{"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_SETUID", "CAP_SYS_ADMIN", "CAP_SYS_RESOURCE"}

// mke2fs makes one inode for each 16 KiB, so the inode limit grants the same share of inodes as of bytes.
const bytesPerInode = 16 << 10

// diskBytes returns the number of bytes of a disk_max other than max.
func diskBytes(text string) (uint64, error) {
	digits, shift := text, 0
	if suffix := strings.IndexByte("KMGTPE", text[len(text)-1]); suffix >= 0 {
		digits, shift = text[:len(text)-1], 10*(suffix+1)
	}
	count, err := strconv.ParseUint(digits, 10, 64)
	if err != nil || count > 1<<63>>shift || count<<shift < bytesPerInode {
		return 0, fmt.Errorf("disk_max is from 16K to 8E, unlike %q", text)
	}
	return count << shift, nil
}

func resourceLimitsRefusal(configuredService service) error {
	if limit := configuredService.CPUMax; limit != nil && !regexp.MustCompile(`^(max|[0-9]+)( [0-9]+)?$`).MatchString(*limit) {
		return fmt.Errorf("cpu_max holds max or a quota in microseconds, optionally with a space and a period, unlike %q", *limit)
	}
	for path, limit := range configuredService.IOMax {
		if !filepath.IsAbs(path) || !regexp.MustCompile(`^(r|w)(bps|iops)=(max|[1-9][0-9]*)( (r|w)(bps|iops)=(max|[1-9][0-9]*))*$`).MatchString(limit) {
			return fmt.Errorf("io_max maps an absolute path to rbps, wbps, riops, and wiops, each a number of 1 or more or max, unlike %q: %q", path, limit)
		}
	}
	limit := configuredService.DiskMax
	if limit == nil {
		if len(configuredService.OwnedDirectories) > 0 && !skipDenyByDefault {
			return errors.New("a service with owned_directories states its disk_max (\"max\" lifts the limit)")
		}
		return nil
	}
	if len(configuredService.OwnedDirectories) == 0 {
		return errors.New("disk_max needs owned_directories, on whose filesystems it holds")
	}
	if !byteLimit.MatchString(*limit) {
		return fmt.Errorf("disk_max holds max or a number of bytes with at most one suffix of K, M, G, T, P, and E, unlike %q", *limit)
	}
	if *limit == "max" {
		return nil
	}
	if configuredService.Capabilities != nil {
		for _, capability := range *configuredService.Capabilities {
			if slices.Contains(quotaEscapes, capability) {
				return fmt.Errorf("a service with a disk_max lists no %s, which lifts it", capability)
			}
		}
	}
	_, err := diskBytes(*limit)
	return err
}

// limitIO writes each limit of io_max to the cgroup's io.max, which takes one disk at a write.
func limitIO(cgroup string, limits map[string]string) error {
	if len(limits) == 0 {
		return nil
	}
	if err := os.MkdirAll(cgroup, 0o755); err != nil {
		return err
	}
	for _, path := range slices.Sorted(maps.Keys(limits)) {
		var status syscall.Stat_t
		if err := syscall.Stat(path, &status); err != nil {
			return fmt.Errorf("io_max: %s: %w", path, err)
		}
		device := uint64(status.Dev)
		number := fmt.Sprintf("%d:%d", device>>8&0xfff|device>>32&^0xfff, device&0xff|device>>12&^0xff)
		disk := "/sys/dev/block/" + number
		if _, err := os.Stat(disk); err != nil {
			return fmt.Errorf("io_max: %s lies on no block device: %w", path, err)
		}
		// io.max takes a whole disk, and a partition's directory lies in its disk's.
		if _, err := os.Stat(disk + "/partition"); err == nil {
			// The kernel resolves the link before the "..", unlike filepath.Join.
			content, err := os.ReadFile(disk + "/../dev")
			if err != nil {
				return fmt.Errorf("io_max: %s: %w", path, err)
			}
			number = strings.TrimSpace(string(content))
		}
		if err := os.WriteFile(cgroup+"/io.max", []byte(number+" "+limits[path]), 0o644); err != nil {
			return fmt.Errorf("io_max: %s: %w", path, err)
		}
	}
	return nil
}

// quotaLimits is struct if_dqblk, whose block limits count KiB.
type quotaLimits struct {
	blockHard, blockSoft, space, inodeHard, inodeSoft, inodes, blockTime, inodeTime uint64
	valid                                                                           uint32
}

func quotactlOn(descriptor, command, user int, argument unsafe.Pointer) error {
	// The call is quotactl_fd, whose number is the same on each architecture.
	if _, _, errno := syscall.Syscall6(443, uintptr(descriptor), uintptr(command), uintptr(user), uintptr(argument), 0, 0); errno != 0 {
		return errno
	}
	return nil
}

// limitDisk sets the user's quota on the filesystem of the descriptor, or clears it for max.
func limitDisk(descriptor, user int, limit string) error {
	// Byte 2 of struct fs_quota_stat holds its flags, and bit 1 says that the kernel enforces user quotas. ext4 and
	// others also set and count quotas that the kernel records without enforcing them.
	var state [256]byte
	// Each quotactl command below is QCMD(command, USRQUOTA): 0x5805 is Q_XGETQSTAT and 0x800008 is Q_SETQUOTA.
	err := quotactlOn(descriptor, 0x5805<<8, 0, unsafe.Pointer(&state))
	enforced := err == nil && state[2]&2 != 0
	// QIF_BLIMITS and QIF_ILIMITS
	limits := quotaLimits{valid: 1 | 4}
	switch {
	case !enforced && limit == "max":
		return nil
	case !enforced:
		return errors.New("disk_max: the filesystem enforces no user quota, which the mount option usrquota turns on")
	case limit != "max":
		bytes, err := diskBytes(limit)
		if err != nil {
			return err
		}
		limits.blockHard, limits.inodeHard = bytes>>10, bytes/bytesPerInode
	}
	if err := quotactlOn(descriptor, 0x800008<<8, user, unsafe.Pointer(&limits)); err != nil {
		return fmt.Errorf("disk_max: %w", err)
	}
	return nil
}
