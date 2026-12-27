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
	"unsafe"
)

// The test binary under the argument restricted-command runs the named command and exits.
func init() {
	if len(os.Args) < 3 || os.Args[1] != "restricted-command" {
		return
	}
	report := func(name string, err error) { fmt.Printf("%s: %v\n", name, err) }
	switch arguments := os.Args[3:]; os.Args[2] {
	case "limits":
		var limit syscall.Rlimit
		other, _ := strconv.Atoi(arguments[0])
		prlimit := func(process int, new, old *syscall.Rlimit) error {
			_, _, errno := syscall.Syscall6(uintptr(systemCallNumbers[runtime.GOARCH].prlimit64), uintptr(process), syscall.RLIMIT_NOFILE, uintptr(unsafe.Pointer(new)), uintptr(unsafe.Pointer(old)), 0, 0)
			if errno != 0 {
				return errno
			}
			return nil
		}
		report("own", prlimit(0, nil, &limit))
		report("own set", prlimit(0, &limit, nil))
		report("other", prlimit(other, nil, &limit))
		report("other set", prlimit(other, &limit, nil))
	case "sockets":
		for _, netlink := range []struct {
			name     string
			protocol int
		}{{"route", syscall.NETLINK_ROUTE}, {"netfilter", syscall.NETLINK_NETFILTER}} {
			_, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW, netlink.protocol)
			report(netlink.name, err)
		}
		_, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
		report("stream pair", err)
		_, err = syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
		report("datagram pair", err)
		_, err = syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_RAW, 0)
		report("raw pair", err)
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
	// memory-files writes the init's sysctl only as PID 1 of a namespace of its own, which holds the value.
	case "memory-files":
		for _, setting := range kernelSettings {
			if setting.name == "vm.memfd_noexec" && os.Getpid() == 1 {
				must(writeKernelSettings([]kernelSetting{setting}))
			}
		}
		create := func(flags uintptr) (uintptr, error) {
			name := [2]byte{'m'}
			descriptor, _, errno := syscall.Syscall(memfdCreate, uintptr(unsafe.Pointer(&name)), flags, 0)
			if errno != 0 {
				return 0, errno
			}
			return descriptor, nil
		}
		program := read("/proc/self/exe")
		// The flags 1, 8, and 0x10 are MFD_CLOEXEC, MFD_NOEXEC_SEAL, and MFD_EXEC.
		_, err := create(0x10)
		report("an executable memory file", err)
		descriptor, err := create(0)
		must(err)
		_, err = syscall.Write(int(descriptor), program)
		must(err)
		path := "/proc/self/fd/" + strconv.Itoa(int(descriptor))
		report("its execution without the flag", syscall.Exec(path, []string{"true"}, nil))
		report("making it executable", syscall.Fchmod(int(descriptor), 0o755))
		_, err = create(1 | 8)
		report("a sealed memory file", err)
		report("a program", exec.Command("/proc/self/exe", "restricted-command", "nothing").Run())
	case "tasks":
		started := 0
		var err error
		for ; started < 64 && err == nil; started++ {
			err = exec.Command("/bin/sleep", "20").Start()
		}
		fmt.Printf("%v %v %s %s\n", started > 1, err != nil && started < 64, strings.TrimSpace(string(read("/sys/fs/cgroup/few/pids.max"))), strings.TrimSpace(string(read("/sys/fs/cgroup/few/memory.oom.group"))))
	// fill-in-child stays after a child that runs out of memory, unless the kernel ends the cgroup whole.
	case "fill-in-child":
		exec.Command("/proc/self/exe", "fill-memory").Run()
		write("survived", "")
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

func TestSystemCallFilterRefusesOtherProcessesLimits(t *testing.T) {
	const allowed, notPermitted = 0x7fff0000, 0x00050001
	for name, callNumbers := range systemCallNumbers {
		filter := otherProcessLimitsFilter(callNumbers)
		for _, call := range []struct {
			number   uint32
			process  uint64
			expected uint32
		}{{callNumbers.prlimit64, 0, allowed}, {callNumbers.prlimit64, 1, notPermitted}, {callNumbers.prlimit64, 1 << 32, allowed},
			{0x40000000 | callNumbers.prlimit64, 1, notPermitted}, {callNumbers.listen, 1, allowed}} {
			if result := filterResult(t, filter, callNumbers.architecture, call.number, call.process); result != call.expected {
				t.Errorf("%s: the call %d of process %d gave %#x", name, call.number, call.process, result)
			}
		}
		if result := filterResult(t, filter, 0, callNumbers.prlimit64); result != 0x80000000 {
			t.Errorf("%s: a call of another architecture gave %#x", name, result)
		}
	}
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

// The filter names every socket, which makes the longest jump that the socket rules take.
func TestSystemCallFilterChecksSocketpairsAndNetlinkProtocols(t *testing.T) {
	const allowed, notPermitted = 0x7fff0000, 0x00050001
	callNumbers := systemCallNumbers[runtime.GOARCH]
	list := []int{int(callNumbers.socket), int(callNumbers.socketpair)}
	var every []string
	for _, kind := range socketKinds {
		every = append(every, kind.name)
	}
	for _, call := range []struct {
		sockets                      []string
		number                       uint32
		family, socketType, protocol uint64
		expected                     uint32
	}{
		{every, callNumbers.socket, syscall.AF_NETLINK, syscall.SOCK_RAW, 22, allowed},
		{every, callNumbers.socket, syscall.AF_PACKET, syscall.SOCK_RAW, 0, notPermitted},
		{every, callNumbers.socketpair, syscall.AF_UNIX, syscall.SOCK_DGRAM, 0, allowed},
		{every, callNumbers.socketpair, syscall.AF_PACKET, syscall.SOCK_RAW, 0, notPermitted},
		{[]string{"packet:ipv4"}, callNumbers.socket, syscall.AF_PACKET, syscall.SOCK_DGRAM | syscall.SOCK_CLOEXEC, 0x0008, allowed},
		{[]string{"packet:ipv4"}, callNumbers.socket, syscall.AF_PACKET, syscall.SOCK_DGRAM, 0x0300, notPermitted},
		{[]string{"packet:ipv4"}, callNumbers.socket, syscall.AF_PACKET, syscall.SOCK_RAW, 0x0008, notPermitted},
		{[]string{"netlink:route"}, callNumbers.socket, syscall.AF_PACKET, syscall.SOCK_DGRAM, 0x0008, notPermitted},
		{[]string{"netlink:route"}, callNumbers.socket, syscall.AF_NETLINK, syscall.SOCK_RAW, 0, allowed},
		{[]string{"netlink:route"}, callNumbers.socket, syscall.AF_NETLINK, syscall.SOCK_RAW, 12, notPermitted},
		{[]string{"netlink:netfilter", "netlink:route"}, callNumbers.socket, syscall.AF_NETLINK, syscall.SOCK_DGRAM, 12, allowed},
		{[]string{"netlink"}, callNumbers.socket, syscall.AF_NETLINK, syscall.SOCK_RAW, 12, allowed},
		{[]string{}, callNumbers.socketpair, syscall.AF_UNIX, syscall.SOCK_STREAM | syscall.SOCK_CLOEXEC, 0, allowed},
		{[]string{}, callNumbers.socketpair, syscall.AF_UNIX, syscall.SOCK_SEQPACKET, 0, allowed},
		{[]string{}, callNumbers.socketpair, syscall.AF_UNIX, syscall.SOCK_DGRAM, 0, notPermitted},
		{[]string{}, callNumbers.socketpair, syscall.AF_UNIX, syscall.SOCK_RAW, 0, notPermitted},
		{[]string{}, callNumbers.socketpair, 30, syscall.SOCK_STREAM, 0, notPermitted},
		{[]string{"unix"}, callNumbers.socketpair, syscall.AF_UNIX, syscall.SOCK_DGRAM, 0, allowed},
	} {
		for _, calls := range []*[]int{&list, nil} {
			filter := systemCallFilter(calls, &call.sockets, nil, callNumbers, 0, true, false, false)
			if result := filterResult(t, filter, callNumbers.architecture, call.number, call.family, call.socketType, call.protocol); result != call.expected {
				t.Errorf("%v: call %d(%d, %d, %d) gave %#x with the list %v", call.sockets, call.number, call.family, call.socketType, call.protocol, result, calls != nil)
			}
		}
	}
	if result := filterResult(t, systemCallFilter(&[]int{int(callNumbers.socket)}, &every, nil, callNumbers, 0, true, false, false), callNumbers.architecture, callNumbers.socketpair, syscall.AF_UNIX, syscall.SOCK_STREAM, 0); result != notPermitted {
		t.Errorf("an unlisted socketpair gave %#x", result)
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

func TestConfigurationRefusesInvalidTasksMaxSocketsAndBindPorts(t *testing.T) {
	for content, expected := range map[string]string{
		`{"services": [{"name": "a", "command": ["/bin/true"], "tasks_max": 0}]}`:                                                                       `a: tasks_max is "max" or a number of 1 or more`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "tasks_max": 1}]}`:                                                                       "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "tasks_max": "max"}]}`:                                                                   "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "tasks_max": "any"}]}`:                                                                   `a: tasks_max is "max" or a number of 1 or more`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "tasks_max": 1.5}]}`:                                                                     `a: tasks_max is "max" or a number of 1 or more`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "allowed_sockets": ["netlink:route"]}]}`:                                                 "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "allowed_sockets": ["netlink:none"]}]}`:                                                  `a: unknown socket "netlink:none"`,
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

func launchRestrictedCommand(t *testing.T, settings string, arguments ...string) string {
	output, err := launchedOutput(t, settings, "restricted-command", arguments...)
	if err != nil {
		t.Errorf("the launch with %s: %v %s", settings, err, output)
	}
	return output
}

func TestLaunchedProcessReachesItsOwnLimitsAlone(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("a mount namespace takes user 0")
	}
	other := exec.Command("/bin/sleep", "30")
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	defer other.Wait()
	defer other.Process.Kill()
	number := strconv.Itoa(other.Process.Pid)
	for _, settings := range []string{`{}`, `{"allowed_system_calls": [` + everySystemCall + `]}`, `{"disabled_defaults": ["system_call_filter"]}`} {
		if output := launchRestrictedCommand(t, settings, "limits", number); output != "own: <nil>\nown set: <nil>\nother: operation not permitted\nother set: operation not permitted\n" {
			t.Errorf("with %s the process printed %q", settings, output)
		}
	}
	if output := launchRestrictedCommand(t, `{"disabled_defaults": ["other_process_limits_block"]}`, "limits", number); output != "own: <nil>\nown set: <nil>\nother: <nil>\nother set: <nil>\n" {
		t.Errorf("without the default the process printed %q", output)
	}
}

func TestLaunchedProcessMakesTheListedNetlinkSocketsAndPairsAlone(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("a mount namespace takes user 0")
	}
	expected := "route: <nil>\nnetfilter: operation not permitted\nstream pair: <nil>\ndatagram pair: operation not permitted\nraw pair: operation not permitted\n"
	for _, list := range []string{`"allowed_system_calls": [` + everySystemCall + `], `, ""} {
		if output := launchRestrictedCommand(t, `{`+list+`"allowed_sockets": ["netlink:route"]}`, "sockets"); output != expected {
			t.Errorf("the process printed %q", output)
		}
	}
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
	command, files := throughLaunch([]string{os.Args[0], "restricted-command", "listens", strconv.Itoa(port)}, nil, settings, nil, nil)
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
	output, _ := exec.Command(os.Args[0], "launch", `{"bind_tcp_ports": [48322]}`, os.Args[0], "restricted-command", "listens", "48322").CombinedOutput()
	if !strings.HasPrefix(string(output), "a listed port: operation not permitted\n") {
		t.Errorf("without a socket for notifications the process printed %q", output)
	}
}

func TestMemoryFilesAreNotExecutable(t *testing.T) {
	// The sysctl of a PID namespace takes CAP_SYS_ADMIN of the machine's first user namespace.
	if os.Getuid() != 0 || inUserNamespace() {
		t.Skip("writing vm.memfd_noexec takes user 0 outside a user namespace")
	}
	command := exec.Command(os.Args[0], "restricted-command", "memory-files")
	command.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWPID}
	expected := "an executable memory file: permission denied\nits execution without the flag: permission denied\n" +
		"making it executable: operation not permitted\na sealed memory file: <nil>\na program: <nil>\n"
	if output, err := command.CombinedOutput(); err != nil || string(output) != expected {
		t.Errorf("the process printed %q %v", output, err)
	}
}

func TestInitBoundsTheTasksOfAServiceAndEndsItWholeForWantOfMemory(t *testing.T) {
	t.Cleanup(func() {
		os.Remove("/sys/fs/cgroup/few")
		os.Remove("/sys/fs/cgroup/whole")
		os.Remove("/sys/fs/cgroup/unbounded")
	})
	directory := performAsPID1(t, os.Args[0], `{"services": [
		{"name": "few", "tasks_max": 32, "wait": true, "command": ["`+os.Args[0]+`", "restricted-command", "tasks"], "environment": ["GOMAXPROCS=1"]},
		{"name": "unbounded", "tasks_max": "max", "memory_max": "max", "wait": true, "command": `+testCommandList("copy", "unbounded-limits", "/sys/fs/cgroup/unbounded/pids.max", "/sys/fs/cgroup/unbounded/memory.max")+`},
		{"name": "whole", "memory_max": "64M", "command": ["`+os.Args[0]+`", "restricted-command", "fill-in-child"]},
		{"name": "last", "wait": true, "command": `+testCommandList("touch-after-lines", "1", "whole: ended", "done")+`}]}`)
	logged := string(read(directory + "/logged"))
	if !strings.Contains(logged, "few: true true 32 1\n") {
		t.Errorf("the init logged %q", logged)
	}
	if limits := string(read(directory + "/unbounded-limits")); limits != "max\nmax\n" {
		t.Errorf("pids.max and memory.max of the service without a bound read %q", limits)
	}
	if _, err := os.Stat(directory + "/survived"); err == nil || !strings.Contains(logged, "whole: ended with status -1\n") {
		t.Errorf("the service outlived its child, and the init logged %q", logged)
	}
}
