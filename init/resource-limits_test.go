package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// quotaDirectory mounts a tmpfs with the options and returns a directory in it for a service of user 2001 to own.
func quotaDirectory(t *testing.T, options string) string {
	if os.Getuid() != 0 {
		t.Skip("mounting takes user 0")
	}
	mountPoint := t.TempDir()
	if err := syscall.Mount("tmpfs", mountPoint, "tmpfs", 0, options); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Unmount(mountPoint, syscall.MNT_DETACH) })
	// The service's user passes through each directory above its own.
	for directory := mountPoint; directory != "/"; directory = filepath.Dir(directory) {
		os.Chmod(directory, 0o755)
	}
	return mountPoint + "/owned"
}

func runFilling(t *testing.T, directory, limit, command string) (string, error) {
	return runBuild(t, `{"services": [{"name": "filling", "wait": true, "user_number": 2001, "group_number": 2001, "owned_directories": ["`+directory+`"],
		"disk_max": "`+limit+`", "command": `+testCommandList(command, directory)+`}]}`)
}

func TestDiskMaxStopsAServiceThatWritesPastIt(t *testing.T) {
	directory := quotaDirectory(t, "usrquota,mode=755")
	for _, limit := range []struct{ limit, command, expected string }{
		{"1M", "fill-disk", "disk quota exceeded"},
		{"1M", "fill-inodes", "disk quota exceeded"},
		{"max", "fill-disk", "wrote 4 MiB"},
	} {
		output, err := runFilling(t, directory, limit.limit, limit.command)
		if err != nil || !strings.Contains(output, limit.expected) {
			t.Errorf("under the disk_max %s, %s gave %v and logged %q", limit.limit, limit.command, err, output)
		}
		entries, _ := filepath.Glob(directory + "/*")
		for _, entry := range entries {
			os.Remove(entry)
		}
	}
}

func TestDiskMaxFailsTheStartWithoutAnEnforcedQuota(t *testing.T) {
	output, err := runFilling(t, quotaDirectory(t, "mode=755"), "1M", "fill-disk")
	if err == nil || !strings.Contains(output, "enforces no user quota") {
		t.Errorf("run gave %v and logged %q", err, output)
	}
}

func TestRunWritesCPUMax(t *testing.T) {
	written := t.TempDir() + "/cpu.max"
	output, err := runBuild(t, `{"services": [{"name": "capped", "wait": true, "cpu_max": "50000 100000", "command": `+testCommandList("copy", written, "/sys/fs/cgroup/confined-test-run/capped/cpu.max")+`}]}`)
	if content, _ := os.ReadFile(written); err != nil || string(content) != "50000 100000\n" {
		t.Errorf("cpu.max read %q, and run gave %v and logged %q", content, err, output)
	}
}

func TestIOMaxLimitsTheDiskOfItsPath(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("cgroups take user 0")
	}
	// A line of mountinfo holds the mount's ID, its parent's, its device, its root, and its mount point.
	content, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		t.Fatal(err)
	}
	directory := ""
	for _, line := range strings.Split(string(content), "\n") {
		fields := strings.Fields(line)
		// A filesystem without a block device has the major number 0, as Btrfs does.
		if len(fields) > 4 && !strings.HasPrefix(fields[2], "0:") {
			directory = fields[4]
			break
		}
	}
	if directory == "" {
		t.Skip("no filesystem lies on a block device")
	}
	// The run's cgroup gets the controller only where the cgroup above enables it.
	if err := os.WriteFile("/sys/fs/cgroup/cgroup.subtree_control", []byte("+io"), 0); err != nil {
		t.Skip(err)
	}
	written := t.TempDir() + "/io.max"
	output, err := runBuild(t, `{"services": [{"name": "capped", "wait": true, "io_max": {"`+directory+`": "wbps=1048576"}, "command": `+testCommandList("copy", written, "/sys/fs/cgroup/confined-test-run/capped/io.max")+`}]}`)
	if content, _ := os.ReadFile(written); err != nil || !strings.Contains(string(content), " rbps=max wbps=1048576 riops=max wiops=max") {
		t.Errorf("io.max read %q, and run gave %v and logged %q", content, err, output)
	}
}

func TestIOMaxFailsTheStartWithoutABlockDevice(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("cgroups take user 0")
	}
	if err := os.WriteFile("/sys/fs/cgroup/cgroup.subtree_control", []byte("+io"), 0); err != nil {
		t.Skip(err)
	}
	output, err := runBuild(t, `{"services": [{"name": "a", "wait": true, "io_max": {"/proc": "wbps=1048576"}, "command": ["/bin/true"]}]}`)
	if err == nil || !strings.Contains(output, "lies on no block device") {
		t.Errorf("run gave %v and logged %q", err, output)
	}
}
