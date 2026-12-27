package main

import (
	"confined/init/loopback"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func init() {
	if len(os.Args) < 3 || os.Args[1] != "listens-command" {
		return
	}
	report := func(name string, err error) { fmt.Printf("%s: %v\n", name, err) }
	switch arguments := os.Args[3:]; os.Args[2] {
	// listens takes a listed port.
	case "listens":
		port, _ := strconv.Atoi(arguments[0])
		socket := func() int {
			descriptor, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
			must(err)
			return descriptor
		}
		bound := socket()
		must(syscall.SetsockoptInt(bound, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1))
		must(syscall.Bind(bound, &syscall.SockaddrInet4{Port: port}))
		report("a listed port", syscall.Listen(bound, 8))
		report("again", syscall.Listen(bound, 8))
		connection, err := net4Dial(port)
		report("a connection", err)
		syscall.Close(connection)
		report("an unbound socket", syscall.Listen(socket(), 8))
		connected := socket()
		must(syscall.Connect(connected, &syscall.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}}))
		report("a connected socket", syscall.Listen(connected, 8))
		unix, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
		must(err)
		must(syscall.Bind(unix, &syscall.SockaddrUnix{Name: "@confined-listens-" + strconv.Itoa(os.Getpid())}))
		report("a Unix socket", syscall.Listen(unix, 8))
		report("a descriptor that is closed", syscall.Listen(1000, 8))
	}
	os.Exit(0)
}

func net4Dial(port int) (int, error) {
	descriptor, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		return 0, err
	}
	return descriptor, syscall.Connect(descriptor, &syscall.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}})
}

func TestListenRulesReportListensAndRefuseIOURing(t *testing.T) {
	for name, callNumbers := range systemCallNumbers {
		for number, expected := range map[uint32]uint32{callNumbers.listen: 0x7fc00000, 425: 0x00050001, callNumbers.socket: 0x7fff0000} {
			if result := filterResult(t, stackedFilter(callNumbers, listenRules(callNumbers)...), callNumbers.architecture, number); result != expected {
				t.Errorf("%s: the call %d gave %#x", name, number, result)
			}
		}
	}
}

func TestListensAreNotifiedWhereTheListNamesPortsAlone(t *testing.T) {
	for _, lists := range []struct {
		confinement confinement
		expected    bool
	}{
		{confinement{}, false},
		{confinement{BindTCPPorts: &[]int{}}, false},
		{confinement{BindTCPPorts: &[]int{80}}, true},
		{confinement{BindTCPPorts: &[]int{80, 0}}, false},
		{confinement{BindTCPPorts: &[]int{80}, AllowedSockets: &[]string{"unix"}}, false},
	} {
		if notified := notifiesListens(lists.confinement); notified != lists.expected {
			t.Errorf("notifiesListens(%+v) is %v", lists.confinement, notified)
		}
	}
}

func TestConfigurationRefusesNotifiedListensUnderDroppedPrivileges(t *testing.T) {
	for content, expected := range map[string]string{
		`{"drop_privileges": {"user_number": 990, "group_number": 990}, "services": [{"name": "a", "command": ["/bin/true"], "bind_tcp_ports": [80]}]}`: "a: a bind_tcp_ports list that names ports without port 0 needs an init that keeps its privileges",
	} {
		loaded = configuration{}
		path := t.TempDir() + "/confined.json"
		write(path, content)
		err := load(path)
		if expected == "" && err != nil || expected != "" && (err == nil || err.Error() != expected) {
			t.Errorf("%s gave %v", content, err)
		}
	}
	loaded = configuration{}
}

func TestNotifiedProcessListensOnItsListedPortsAlone(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("a network namespace takes user 0")
	}
	runtime.LockOSThread()
	if err := syscall.Unshare(syscall.CLONE_NEWNET); err != nil {
		t.Fatal(err)
	}
	write("/proc/sys/net/mptcp/enabled", "0")
	control, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil || loopback.BringUp(control) != nil {
		t.Fatal(err)
	}
	syscall.Close(control)
	const port = 48322
	expected := "a listed port: <nil>\nagain: <nil>\na connection: <nil>\nan unbound socket: operation not permitted\n" +
		"a connected socket: operation not permitted\na Unix socket: <nil>\na descriptor that is closed: bad file descriptor\n"
	settings := launchSettings{confinement: confinement{BindTCPPorts: &[]int{port}}}
	command, files := throughLaunch([]string{os.Args[0], "listens-command", "listens", strconv.Itoa(port)}, nil, settings, nil, nil)
	launched := exec.Command(command[0], command[1:]...)
	launched.ExtraFiles = files
	launched.WaitDelay = 5 * time.Second
	if output, err := launched.CombinedOutput(); err != nil || string(output) != expected {
		t.Errorf("the process printed %q %v", output, err)
	}
	// The init closes the listener once every process under its filter has ended.
	listeners := func() int {
		descriptors, _ := filepath.Glob("/proc/self/fd/*")
		return len(slices.DeleteFunc(descriptors, func(descriptor string) bool {
			target, _ := os.Readlink(descriptor)
			return target != "anon_inode:seccomp notify"
		}))
	}
	for deadline := time.Now().Add(5 * time.Second); listeners() > 0 && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
	}
	if count := listeners(); count != 0 {
		t.Errorf("%d listeners stay open", count)
	}
	// Without the socket for notifications, each listen of a process with a list of ports fails.
	// Its connection to the port then fails, which ends the command early.
	output, _ := exec.Command(os.Args[0], "launch", `{"bind_tcp_ports": [48322]}`, os.Args[0], "listens-command", "listens", "48322").CombinedOutput()
	if !strings.HasPrefix(string(output), "a listed port: operation not permitted\n") {
		t.Errorf("without that socket the process printed %q", output)
	}
}
