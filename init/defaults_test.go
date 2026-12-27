package main

import (
	"os"
	"strings"
	"syscall"
	"testing"
)

// defaultsReport returns what the calling process can do of what the defaults take away.
func defaultsReport() string {
	var report strings.Builder
	status := read("/proc/self/status")
	for _, name := range []string{"Groups:", "CapPrm:", "CapBnd:", "NoNewPrivs:", "Seccomp:"} {
		report.WriteString(strings.Join(strings.Fields(linesContaining(status, name)), " ") + "\n")
	}
	allowed := func(name string, err error) {
		answer := "allowed"
		if err != nil {
			answer = err.Error()
		}
		report.WriteString(name + ": " + answer + "\n")
	}
	open := func(path string) error {
		file, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err == nil {
			file.Close()
		}
		return err
	}
	allowed("write a kernel setting", open("/proc/sys/kernel/sysrq"))
	_, err := os.Lstat("/sys/kernel/security/lsm")
	allowed("see the security filesystem", err)
	_, err = os.Lstat("/dev/defaults-test")
	allowed("see a device of the machine", err)
	_, err = os.Lstat("/dev/defaults-test-listed")
	allowed("see the listed device", err)
	allowed("unshare the filesystem context", syscall.Unshare(syscall.CLONE_FS))
	allowed("unshare the mounts", syscall.Unshare(syscall.CLONE_NEWNS))
	return report.String()
}

const confinedDefaults = `Groups:
CapPrm: 0000000000000000
CapBnd: 0000000000000000
NoNewPrivs: 0
Seccomp: 2
write a kernel setting: open /proc/sys/kernel/sysrq: read-only file system
see the security filesystem: lstat /sys/kernel/security/lsm: no such file or directory
see a device of the machine: lstat /dev/defaults-test: no such file or directory
see the listed device: allowed
unshare the filesystem context: allowed
unshare the mounts: operation not permitted
`

// makeTestDevices gives the machine of the init two nodes of the null device.
func makeTestDevices() {
	for _, path := range []string{"/dev/defaults-test", "/dev/defaults-test-listed"} {
		touch(path)
		must(syscall.Mount("/dev/null", path, "", syscall.MS_BIND, ""))
	}
}

func TestInitGivesAServiceAndAStepOfUser0TheDefaults(t *testing.T) {
	directory := performAsPID1(t, os.Args[0], `{"steps": [{"run_command": `+testCommandList("make-test-devices")+`, "capabilities": ["CAP_SYS_ADMIN"]},
		{"run_command": `+testCommandList("write-defaults-report", "step")+`, "devices": ["/dev/defaults-test-listed"]}],
		"services": [{"name": "first", "command": `+testCommandList("write-defaults-report", "service")+`, "devices": ["/dev/defaults-test-listed"], "wait": true},
		{"name": "last", "command": ["/bin/touch", "done"]}]}`)
	for _, process := range []string{"step", "service"} {
		if report, err := os.ReadFile(directory + "/" + process); err != nil || string(report) != confinedDefaults {
			t.Errorf("the %s reported %q %v", process, report, err)
		}
	}
}

func TestInitLeavesOutEachDisabledDefault(t *testing.T) {
	directory := performAsPID1(t, os.Args[0], `{"steps": [{"run_command": `+testCommandList("make-test-devices")+`, "capabilities": ["CAP_SYS_ADMIN"]}],
		"services": [{"name": "first", "command": `+testCommandList("write-defaults-report", "disabled")+`, "wait": true,
			"disabled_defaults": ["system_call_filter", "protected_paths", "private_devices", "executable_mapping_block", "other_process_limits_block", "other_process_scheduling_block"]},
		{"name": "admin", "command": `+testCommandList("write-defaults-report", "admin")+`, "wait": true, "capabilities": ["CAP_SYS_ADMIN"]},
		{"name": "last", "command": ["/bin/touch", "done"]}]}`)
	for process, expected := range map[string][]string{
		"disabled": {"Seccomp: 0\n", "write a kernel setting: allowed\n", "see a device of the machine: allowed\n", "CapBnd: 0000000000000000\n"},
		"admin":    {"Seccomp: 2\n", "write a kernel setting: allowed\n", "see a device of the machine: allowed\n", "CapBnd: 0000000000200000\n", "unshare the mounts: allowed\n"},
	} {
		report, err := os.ReadFile(directory + "/" + process)
		for _, line := range expected {
			if err != nil || !strings.Contains(string(report), line) {
				t.Errorf("the %s service reported %q %v, which lacks %q", process, report, err, line)
			}
		}
	}
}
