package main

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

// runBuild runs the configuration in the run mode, in a cgroup of its own, and returns the output.
func runBuild(t *testing.T, configuration string) (string, error) {
	if os.Getuid() != 0 {
		t.Skip("cgroups take user 0")
	}
	file := t.TempDir() + "/confined.json"
	if err := os.WriteFile(file, []byte(configuration), 0o644); err != nil {
		t.Fatal(err)
	}
	cgroup := "/sys/fs/cgroup/confined-test-run"
	if err := os.MkdirAll(cgroup, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		os.Remove(cgroup + "/init")
		removeCgroup(cgroup)
	})
	output, err := exec.Command(os.Args[0], "run", file, cgroup).CombinedOutput()
	return string(output), err
}

func TestRunEndsAProcessThatAServiceLeftRunning(t *testing.T) {
	left := t.TempDir() + "/left"
	output, err := runBuild(t, `{"services": [{"name": "leaves", "command": `+testCommandList("leave-sleep")+`, "wait": true},
		{"name": "after", "command": ["/bin/touch", "`+left+`"], "wait": true}]}`)
	if _, statErr := os.Stat(left); err != nil || statErr != nil {
		t.Errorf("run gave %v %v and logged %q", err, statErr, output)
	}
}

// addAddress gives the loopback interface the address under an alias.
func addAddress(t *testing.T, address net.IP) {
	socket, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(socket)
	// The request is an ifreq that names lo:1 and holds a sockaddr_in, for SIOCSIFADDR.
	request := [40]byte{'l', 'o', ':', '1', 16: syscall.AF_INET}
	copy(request[20:], address.To4())
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(socket), syscall.SIOCSIFADDR, uintptr(unsafe.Pointer(&request))); errno != 0 {
		t.Fatal(errno)
	}
	t.Cleanup(func() {
		closing, _ := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
		down := [40]byte{'l', 'o', ':', '1'}
		syscall.Syscall(syscall.SYS_IOCTL, uintptr(closing), syscall.SIOCSIFFLAGS, uintptr(unsafe.Pointer(&down)))
		syscall.Close(closing)
	})
}

func TestRunKeepsAServiceFromTheInstanceMetadataAddress(t *testing.T) {
	if os.Getuid() != 0 || inUserNamespace() {
		t.Skip("adding an address takes user 0 in the first user namespace")
	}
	address := "169.254.169.254:8771"
	addAddress(t, net.ParseIP("169.254.169.254"))
	listener, err := net.Listen("tcp4", address)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	output, err := runBuild(t, `{"services": [{"name": "blocked", "command": `+testCommandList("connect", address)+`, "wait": true},
		{"name": "allowed", "command": `+testCommandList("connect", address)+`, "wait": true, "disabled_defaults": ["metadata_block"]}]}`)
	if err != nil || !strings.Contains(output, "blocked: connected false\n") || !strings.Contains(output, "allowed: connected true\n") {
		t.Errorf("run gave %v and logged %q", err, output)
	}
}

// A socket of listen keeps the cgroup of the init, whose metadata block holds for a service that disables its own.
func TestRunKeepsTheSocketsOfListenFromTheInstanceMetadataAddress(t *testing.T) {
	if os.Getuid() != 0 || inUserNamespace() {
		t.Skip("adding an address takes user 0 in the first user namespace")
	}
	address := "169.254.169.254:8773"
	addAddress(t, net.ParseIP("169.254.169.254"))
	receiver, err := net.ListenPacket("udp4", address)
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	output, err := runBuild(t, `{"services": [{"name": "sender", "command": `+testCommandList("send-from-the-passed-and-a-new-socket", address)+`, "wait": true,
		"listen": ["udp:8774"], "disabled_defaults": ["metadata_block"]}]}`)
	if err != nil || !strings.Contains(output, "sender: the passed socket sent: operation not permitted\n") || !strings.Contains(output, "sender: a new socket sent: <nil>\n") {
		t.Errorf("run gave %v and logged %q", err, output)
	}
}

func TestRunGivesAServiceInAnImagesRootItsDefaults(t *testing.T) {
	image, results := t.TempDir(), t.TempDir()
	own, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	output, err := runBuild(t, `{"services": [{"name": "image", "command": ["/test", "test-command", "write-defaults-report", "/results/report"], "wait": true,
		"image_root": {"directory": "`+image+`", "binds": [{"source": "`+filepath.Clean(own)+`", "target": "/test"}, {"source": "`+results+`", "target": "/results", "writable": true}]}}]}`)
	report, readErr := os.ReadFile(results + "/report")
	// The image's /proc/sys is read-only, its /sys is empty, and its /dev holds the harmless devices alone.
	for _, line := range []string{"CapBnd: 0000000000000000\n", "Seccomp: 2\n", "write a kernel setting: open /proc/sys/kernel/sysrq: read-only file system\n", "see a device of the machine: lstat /dev/defaults-test: no such file or directory\n"} {
		if err != nil || readErr != nil || !strings.Contains(string(report), line) {
			t.Errorf("run gave %v %q and the report %q %v lacks %q", err, output, report, readErr, line)
		}
	}
}
