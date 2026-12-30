package main

import (
	"bytes"
	"encoding/binary"
	"maps"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// filterResult runs the seccomp program on a call as the kernel does, for the six instructions that
// systemCallFilter writes.
func filterResult(t *testing.T, filter []syscall.SockFilter, architecture, systemCallNumber uint32, arguments ...uint64) uint32 {
	data := make([]byte, 64)
	binary.LittleEndian.PutUint32(data[0:], systemCallNumber)
	binary.LittleEndian.PutUint32(data[4:], architecture)
	for index, argument := range arguments {
		binary.LittleEndian.PutUint64(data[16+8*index:], argument)
	}
	var accumulator uint32
	for position := 0; position < len(filter); position++ {
		instruction := filter[position]
		switch instruction.Code {
		case 0x20:
			accumulator = binary.LittleEndian.Uint32(data[instruction.K:])
		case 0x54:
			accumulator &= instruction.K
		case 0x05:
			position += int(instruction.K)
		case 0x15, 0x25, 0x45:
			if instruction.Code == 0x15 && accumulator == instruction.K || instruction.Code == 0x25 && accumulator > instruction.K || instruction.Code == 0x45 && accumulator&instruction.K != 0 {
				position += int(instruction.Jt)
			} else {
				position += int(instruction.Jf)
			}
		case 0x06:
			return instruction.K
		default:
			t.Fatalf("instruction %d has the code %#x", position, instruction.Code)
		}
	}
	t.Fatal("the program ended without a result")
	return 0
}

func TestSystemCallFilter(t *testing.T) {
	if own := systemCallNumbers[runtime.GOARCH]; own.setns != setnsNumber || own.clone != syscall.SYS_CLONE || own.unshare != syscall.SYS_UNSHARE || own.ioctl != syscall.SYS_IOCTL || own.socket != syscall.SYS_SOCKET ||
		own.execve != syscall.SYS_EXECVE || own.write != syscall.SYS_WRITE || own.exitGroup != syscall.SYS_EXIT_GROUP {
		t.Errorf("the numbers of %s are %+v, which differ from the constants of this architecture", runtime.GOARCH, own)
	}
	const allowed, notPermitted, notImplemented = 0x7fff0000, 0x00050001, 0x00050026
	// The numbers are those of the kernel's tables for each architecture, and 39 is getpid on amd64 and umount2 on arm64.
	for name, callNumbers := range map[string]struct{ architecture, other, clone, clone3, unshare, setns, ioctl, execve, write, exitGroup, listed, unlisted uint32 }{
		"arm64": {0xc00000b7, 0xc000003e, 220, 435, 97, 268, 29, 221, 64, 94, 172, 39},
		"amd64": {0xc000003e, 0xc00000b7, 56, 435, 272, 308, 16, 59, 1, 231, 39, 172},
	} {
		list := []int{int(callNumbers.listed), int(callNumbers.clone), int(callNumbers.clone3), int(callNumbers.unshare), int(callNumbers.setns), int(callNumbers.ioctl)}
		for _, call := range []struct {
			description      string
			list             []int
			systemCallNumber uint32
			arguments        []uint64
			expected         uint32
		}{
			{"a listed call", list, callNumbers.listed, nil, allowed},
			{"an unlisted call", list, callNumbers.unlisted, nil, notPermitted},
			{"execve without a list entry", []int{0}, callNumbers.execve, nil, allowed},
			{"write without a list entry", []int{0}, callNumbers.write, nil, allowed},
			{"exit_group without a list entry", []int{0}, callNumbers.exitGroup, nil, allowed},
			{"a listed clone of a thread", list, callNumbers.clone, []uint64{0x3d0f00}, allowed},
			{"a listed clone of a process with SIGCHLD", list, callNumbers.clone, []uint64{17}, allowed},
			{"an unlisted clone of a thread", []int{0}, callNumbers.clone, []uint64{0x3d0f00}, notPermitted},
			{"a listed clone with CLONE_NEWUSER", list, callNumbers.clone, []uint64{0x10000000 | 17}, notPermitted},
			{"a listed clone with CLONE_NEWNET", list, callNumbers.clone, []uint64{0x40000000}, notPermitted},
			{"a listed clone with CLONE_NEWNS and bits above the low word", list, callNumbers.clone, []uint64{0xffffffff00020000}, notPermitted},
			{"a listed unshare with CLONE_FS", list, callNumbers.unshare, []uint64{0x200}, allowed},
			{"a listed unshare with CLONE_NEWIPC", list, callNumbers.unshare, []uint64{0x08000000}, notPermitted},
			{"a listed unshare with CLONE_NEWTIME", list, callNumbers.unshare, []uint64{0x80}, notPermitted},
			{"a listed unshare with CLONE_FS, CLONE_FILES, and CLONE_SYSVSEM", list, callNumbers.unshare, []uint64{0x200 | 0x400 | 0x40000}, allowed},
			{"a listed unshare with UNSHARE_EMPTY_MNTNS", list, callNumbers.unshare, []uint64{0x00100000}, notPermitted},
			{"a listed unshare with UNSHARE_EMPTY_MNTNS and CLONE_FS", list, callNumbers.unshare, []uint64{0x00100000 | 0x200}, notPermitted},
			{"a listed unshare with a bit that no kernel names yet", list, callNumbers.unshare, []uint64{0x1}, notPermitted},
			{"a listed clone with CLONE_PARENT_SETTID, the bit of UNSHARE_EMPTY_MNTNS", list, callNumbers.clone, []uint64{0x00100000 | 17}, allowed},
			{"a listed setns", list, callNumbers.setns, []uint64{3, 0}, notPermitted},
			{"a listed clone3", list, callNumbers.clone3, nil, notImplemented},
			{"an unlisted clone3", []int{0}, callNumbers.clone3, nil, notImplemented},
			{"a listed ioctl with TCGETS", list, callNumbers.ioctl, []uint64{0, 0x5401}, allowed},
			{"a listed ioctl with TIOCSTI", list, callNumbers.ioctl, []uint64{0, 0x5412}, notPermitted},
			{"a listed ioctl with TIOCLINUX", list, callNumbers.ioctl, []uint64{0, 0x541c}, notPermitted},
			{"a listed ioctl with TIOCSTI and bits above the low word", list, callNumbers.ioctl, []uint64{0, 0x100005412}, notPermitted},
			{"an unlisted ioctl with TCGETS", []int{0}, callNumbers.ioctl, []uint64{0, 0x5401}, notPermitted},
		} {
			if result := filterResult(t, systemCallFilter(&call.list, nil, nil, systemCallNumbers[name], 0, true, false, false), callNumbers.architecture, call.systemCallNumber, call.arguments...); result != call.expected {
				t.Errorf("%s: %s gave %#x in place of %#x", name, call.description, result, call.expected)
			}
		}
		if result := filterResult(t, systemCallFilter(&list, nil, nil, systemCallNumbers[name], 0, true, false, false), callNumbers.other, callNumbers.listed); result != 0x80000000 {
			t.Errorf("%s: a listed call of the other architecture gave %#x", name, result)
		}
	}
}

// The numbers of personality are those of the kernel's tables, and 0x0400000 is READ_IMPLIES_EXEC.
func TestSystemCallFilterOfAListHoldsPersonalityToTheValuesOfTheDefaultFilter(t *testing.T) {
	const allowed, notPermitted = 0x7fff0000, 0x00050001
	for name, numbers := range map[string]struct{ architecture, personality, getpid uint32 }{"arm64": {0xc00000b7, 92, 172}, "amd64": {0xc000003e, 135, 39}} {
		for _, call := range []struct {
			description string
			list        []int
			argument    uint64
			expected    uint32
		}{
			{"a listed personality of 0", []int{int(numbers.personality)}, 0, allowed},
			{"a listed personality as a query", []int{int(numbers.personality)}, 0xffffffff, allowed},
			{"a listed personality with ADDR_NO_RANDOMIZE and UNAME26", []int{int(numbers.personality)}, 0x20000 | 0x40000, notPermitted},
			{"a listed personality with READ_IMPLIES_EXEC", []int{int(numbers.personality)}, 0x0400000, notPermitted},
			{"a listed personality without address randomization", []int{int(numbers.personality)}, 0x40000, notPermitted},
			{"an unlisted personality of 0", []int{int(numbers.getpid)}, 0, notPermitted},
		} {
			for _, byDefault := range []bool{true, false} {
				if result := filterResult(t, systemCallFilter(&call.list, nil, nil, systemCallNumbers[name], 0, byDefault, false, false), numbers.architecture, numbers.personality, call.argument); result != call.expected {
					t.Errorf("%s: %s gave %#x in place of %#x", name, call.description, result, call.expected)
				}
			}
		}
	}
}

// The flags 1, 2, and 4 are PROT_READ, PROT_WRITE, and PROT_EXEC, and 0x8000 is SHM_EXEC.
func TestSystemCallFilterRefusesListenAndExecutableMappings(t *testing.T) {
	const allowed, notPermitted = 0x7fff0000, 0x00050001
	callNumbers := systemCallNumbers[runtime.GOARCH]
	list := []int{int(callNumbers.listen), int(callNumbers.mmap), int(callNumbers.mprotect), int(callNumbers.pkeyMprotect), int(callNumbers.shmat), int(callNumbers.socket)}
	for _, call := range []struct {
		description                            string
		systemCallNumber                       uint32
		arguments                              []uint64
		refuseListen, refuseExecutableMappings bool
		expected                               uint32
	}{
		{"listen", callNumbers.listen, []uint64{3, 1}, false, false, allowed},
		{"listen where it is refused", callNumbers.listen, []uint64{3, 1}, true, false, notPermitted},
		{"an executable mmap", callNumbers.mmap, []uint64{0, 4096, 5}, false, false, allowed},
		{"an executable mmap where it is refused", callNumbers.mmap, []uint64{0, 4096, 5}, false, true, notPermitted},
		{"a writable mmap where executable ones are refused", callNumbers.mmap, []uint64{0, 4096, 3}, false, true, allowed},
		{"an executable mprotect where it is refused", callNumbers.mprotect, []uint64{0, 4096, 5}, false, true, notPermitted},
		{"an executable pkey_mprotect where it is refused", callNumbers.pkeyMprotect, []uint64{0, 4096, 4}, false, true, notPermitted},
		{"an executable shmat where it is refused", callNumbers.shmat, []uint64{0, 0, 0x8000}, false, true, notPermitted},
		{"a shmat where executable ones are refused", callNumbers.shmat, []uint64{0, 0, 0}, false, true, allowed},
		{"an AF_ALG socket of a listed socket call", callNumbers.socket, []uint64{38, 5}, false, false, notPermitted},
		{"an AF_VSOCK socket of a listed socket call", callNumbers.socket, []uint64{40, 1}, false, false, notPermitted},
		{"a Unix socket of a listed socket call", callNumbers.socket, []uint64{syscall.AF_UNIX, 1}, false, false, allowed},
	} {
		for _, listed := range []*[]int{&list, nil} {
			filter := systemCallFilter(listed, nil, nil, callNumbers, 0, true, call.refuseListen, call.refuseExecutableMappings)
			if result := filterResult(t, filter, callNumbers.architecture, call.systemCallNumber, call.arguments...); result != call.expected {
				t.Errorf("%s with the list %v gave %#x in place of %#x", call.description, listed != nil, result, call.expected)
			}
		}
	}
}

func TestListenIsRefusedWhereNoTCPPortIsBound(t *testing.T) {
	none, one := []int{}, []int{80}
	for _, lists := range []struct {
		confinement confinement
		expected    bool
	}{
		{confinement{}, false},
		{confinement{BindTCPPorts: &none}, true},
		{confinement{BindTCPPorts: &one}, false},
		{confinement{BindTCPPorts: &none, AllowedSockets: &[]string{"unix"}}, false},
		{confinement{BindTCPPorts: &none, AllowedSockets: &[]string{"unix", "tcp6"}}, true},
	} {
		if refused := refusesListen(lists.confinement); refused != lists.expected {
			t.Errorf("refusesListen(%+v) is %v", lists.confinement, refused)
		}
	}
}

// Each call is socket with a family, a type with its flags, and a protocol.
func TestSystemCallFilterChecksTheSocketThatACallAsksFor(t *testing.T) {
	const allowed, notPermitted = 0x7fff0000, 0x00050001
	callNumbers := systemCallNumbers[runtime.GOARCH]
	list := []int{int(callNumbers.socket)}
	sockets := []string{"unix", "tcp4", "udp6"}
	for _, call := range []struct {
		description                  string
		list                         []int
		sockets                      []string
		family, socketType, protocol uint64
		expected                     uint32
	}{
		{"a Unix stream", list, sockets, syscall.AF_UNIX, syscall.SOCK_STREAM, 0, allowed},
		{"a Unix datagram", list, sockets, syscall.AF_UNIX, syscall.SOCK_DGRAM, 0, allowed},
		{"TCP over IPv4 with flags", list, sockets, syscall.AF_INET, syscall.SOCK_STREAM | syscall.SOCK_CLOEXEC | syscall.SOCK_NONBLOCK, syscall.IPPROTO_TCP, allowed},
		{"TCP over IPv4 by the default protocol", list, sockets, syscall.AF_INET, syscall.SOCK_STREAM, 0, allowed},
		{"MPTCP over IPv4", list, sockets, syscall.AF_INET, syscall.SOCK_STREAM, 262, notPermitted},
		{"an ICMP datagram over IPv4", list, sockets, syscall.AF_INET, syscall.SOCK_DGRAM, syscall.IPPROTO_ICMP, notPermitted},
		{"UDP over IPv4", list, sockets, syscall.AF_INET, syscall.SOCK_DGRAM, 0, notPermitted},
		{"a raw IPv4 socket", list, sockets, syscall.AF_INET, syscall.SOCK_RAW, 0, notPermitted},
		{"TCP over IPv6", list, sockets, syscall.AF_INET6, syscall.SOCK_STREAM, 0, notPermitted},
		{"UDP over IPv6", list, sockets, syscall.AF_INET6, syscall.SOCK_DGRAM, syscall.IPPROTO_UDP, allowed},
		{"a netlink socket", list, sockets, syscall.AF_NETLINK, syscall.SOCK_RAW, 0, notPermitted},
		{"a packet socket", list, sockets, syscall.AF_PACKET, syscall.SOCK_RAW, 0, notPermitted},
		{"a Unix stream under an empty list", list, []string{}, syscall.AF_UNIX, syscall.SOCK_STREAM, 0, notPermitted},
		{"a Unix stream without socket in the call list", []int{0}, sockets, syscall.AF_UNIX, syscall.SOCK_STREAM, 0, notPermitted},
	} {
		filter := systemCallFilter(&call.list, &call.sockets, nil, callNumbers, 0, true, false, false)
		if result := filterResult(t, filter, callNumbers.architecture, callNumbers.socket, call.family, call.socketType, call.protocol); result != call.expected {
			t.Errorf("%s gave %#x in place of %#x", call.description, result, call.expected)
		}
	}
}

// A filter without a call list refuses bpf and the calls that make a socket past the socket rule, and passes the rest.
func TestSystemCallFilterWithoutACallList(t *testing.T) {
	const allowed, notPermitted = 0x7fff0000, 0x00050001
	callNumbers := systemCallNumbers[runtime.GOARCH]
	filter := systemCallFilter(nil, &[]string{"unix"}, nil, callNumbers, 0, true, false, false)
	for _, call := range []struct {
		description string
		number      uint32
		family      uint64
		expected    uint32
	}{
		{"a Unix socket", callNumbers.socket, syscall.AF_UNIX, allowed},
		{"an IPv4 socket", callNumbers.socket, syscall.AF_INET, notPermitted},
		{"io_uring_setup", 425, 0, notPermitted},
		{"bpf", refusedNumber(t, "bpf"), 0, notPermitted},
		{"an x32 call", 0x40000000 | callNumbers.socket, syscall.AF_UNIX, notPermitted},
		{"getpid", uint32(syscall.SYS_GETPID), 0, allowed},
	} {
		if result := filterResult(t, filter, callNumbers.architecture, call.number, call.family, syscall.SOCK_STREAM, 0); result != call.expected {
			t.Errorf("%s gave %#x in place of %#x", call.description, result, call.expected)
		}
	}
}

// refusedNumber returns the number of the named entry of refusedCalls on the machine's architecture.
func refusedNumber(t *testing.T, name string) uint32 {
	for _, refused := range refusedCalls {
		if number, known := refused.numbers[systemCallNumbers[runtime.GOARCH].architecture]; known && refused.name == name {
			return number
		}
	}
	t.Fatalf("no refused call %s", name)
	return 0
}

func TestDefaultSystemCallFilter(t *testing.T) {
	const allowed, notPermitted, notImplemented = 0x7fff0000, 0x00050001, 0x00050026
	callNumbers := systemCallNumbers[runtime.GOARCH]
	for _, call := range []struct {
		description  string
		capabilities []string
		number       uint32
		arguments    []uint64
		expected     uint32
	}{
		{"getpid", nil, uint32(syscall.SYS_GETPID), nil, allowed},
		{"mount", nil, refusedNumber(t, "mount"), nil, notPermitted},
		{"mount with CAP_SYS_ADMIN", []string{"CAP_SYS_ADMIN"}, refusedNumber(t, "mount"), nil, allowed},
		{"finit_module with CAP_SYS_ADMIN", []string{"CAP_SYS_ADMIN"}, refusedNumber(t, "finit_module"), nil, notPermitted},
		{"finit_module with CAP_SYS_MODULE", []string{"CAP_SYS_MODULE"}, refusedNumber(t, "finit_module"), nil, allowed},
		{"bpf with CAP_BPF", []string{"CAP_BPF"}, refusedNumber(t, "bpf"), nil, allowed},
		{"keyctl with CAP_SYS_ADMIN", []string{"CAP_SYS_ADMIN"}, refusedNumber(t, "keyctl"), nil, notPermitted},
		{"io_uring_setup", nil, refusedNumber(t, "io_uring_setup"), nil, notPermitted},
		{"a clone of a thread", nil, callNumbers.clone, []uint64{0x3d0f00}, allowed},
		{"a clone with CLONE_NEWUSER", nil, callNumbers.clone, []uint64{0x10000000}, notPermitted},
		{"clone3", nil, callNumbers.clone3, nil, notImplemented},
		{"clone3 with CAP_SYS_ADMIN", []string{"CAP_SYS_ADMIN"}, callNumbers.clone3, nil, allowed},
		{"ioctl with TIOCSTI", []string{"CAP_SYS_ADMIN"}, callNumbers.ioctl, []uint64{0, 0x5412}, notPermitted},
		{"personality as a query", nil, callNumbers.personality, []uint64{0xffffffff}, allowed},
		{"personality without address randomization", nil, callNumbers.personality, []uint64{0x40000}, notPermitted},
		{"a TCP socket", nil, callNumbers.socket, []uint64{syscall.AF_INET, syscall.SOCK_STREAM}, allowed},
		{"a socket of the kernel's cryptography", nil, callNumbers.socket, []uint64{38, syscall.SOCK_SEQPACKET}, notPermitted},
		{"a socket to a virtual machine's host", nil, callNumbers.socket, []uint64{40, syscall.SOCK_STREAM}, notPermitted},
		{"a call past the newest known one", nil, highestSystemCall + 1, nil, notImplemented},
	} {
		filter := systemCallFilter(nil, nil, nil, callNumbers, listedCapabilities(&call.capabilities), true, false, false)
		if result := filterResult(t, filter, callNumbers.architecture, call.number, call.arguments...); result != call.expected {
			t.Errorf("%s gave %#x in place of %#x", call.description, result, call.expected)
		}
	}
}

// The generator derives the calls and the mmap values of the init's own programs, the launch image among them, into
// init-system-calls. A list and a rule of mmap that hold none of them pass those of the runtime's four calls.
func TestFilterOfAListPassesTheCallsOfTheLaunchImagesRuntime(t *testing.T) {
	const allowed, notPermitted = 0x7fff0000, 0x00050001
	for architecture, callNumbers := range systemCallNumbers {
		derived, err := os.ReadFile("../generator/init-system-calls/" + architecture + ".list")
		if err != nil {
			t.Fatal(err)
		}
		numbers := generatorNumbers(t, architecture)
		mmap := uint32(numbers["mmap"])
		list := []int{numbers["getpid"]}
		filter := systemCallFilter(&list, nil, parsedArguments(t, `{"mmap": [{"prot": ["PROT_READ"], "flags": ["MAP_SHARED"]}]}`), callNumbers, 0, true, false, false)
		for _, call := range []string{"mmap", "futex", "rt_sigreturn", "prlimit64"} {
			if !strings.Contains(string(derived), "\nsyscall SYS_"+strings.ToUpper(call)+"\n") {
				t.Errorf("%s: the init's derived list lacks %s", architecture, call)
			}
			if call != "mmap" && filterResult(t, filter, callNumbers.architecture, uint32(numbers[call])) != allowed {
				t.Errorf("%s: the filter refuses %s", architecture, call)
			}
		}
		values := map[string][]uint64{}
		for _, match := range regexp.MustCompile(`(?m)^argument mmap (prot|flags)=(\d+)$`).FindAllStringSubmatch(string(derived), -1) {
			value, _ := strconv.ParseUint(match[2], 10, 32)
			values[match[1]] = append(values[match[1]], value)
		}
		if len(values["prot"]) == 0 || len(values["flags"]) == 0 {
			t.Fatalf("%s: the init's derived list holds the mmap values %v", architecture, values)
		}
		for _, prot := range values["prot"] {
			for _, flags := range values["flags"] {
				if filterResult(t, filter, callNumbers.architecture, mmap, 0, 4096, prot, flags) != allowed {
					t.Errorf("%s: the filter refuses the runtime's mmap with prot %d and flags %d", architecture, prot, flags)
				}
			}
		}
		// The rule passes a shared read-only mapping. A private file mapping (flags 2), a shared anonymous one
		// (0x21), and anonymous memory to read alone or to execute are outside the rule and the runtime's values.
		for _, call := range []struct{ prot, flags uint64 }{{3, 2}, {3, 0x21}, {1, 0x22}, {7, 0x22}, {5, 0x32}} {
			if filterResult(t, filter, callNumbers.architecture, mmap, 0, 4096, call.prot, call.flags) != notPermitted {
				t.Errorf("%s: the filter passes mmap with prot %d and flags %#x", architecture, call.prot, call.flags)
			}
		}
		if filterResult(t, filter, callNumbers.architecture, mmap, 0, 4096, 1, 1) != allowed {
			t.Errorf("%s: the filter refuses the mmap of the rule", architecture)
		}
	}
}

// SIGURG is the signal with which the Go runtime preempts a goroutine. A launch image that takes one between its
// filter and its execve returns from the handler and wakes a thread under the list, which here holds exit_group alone.
func TestLaunchUnderAListOfOneCallEndsWhileSignalsArrive(t *testing.T) {
	settings := `{"allowed_system_calls": [` + strconv.Itoa(int(systemCallNumbers[runtime.GOARCH].exitGroup)) + `]}`
	absent := t.TempDir() + "/absent"
	for range 300 {
		var output bytes.Buffer
		launched := exec.Command(os.Args[0], "launch", settings, absent)
		launched.Stdout, launched.Stderr = &output, &output
		if err := launched.Start(); err != nil {
			t.Fatal(err)
		}
		ended := make(chan error, 1)
		go func() { ended <- launched.Wait() }()
		var err error
		for deadline, running := time.Now().Add(10*time.Second), true; running; {
			select {
			case err = <-ended:
				running = false
			default:
				if time.Now().After(deadline) {
					launched.Process.Kill()
					t.Fatalf("the launch image ran for 10 seconds and printed %q", output.String())
				}
				launched.Process.Signal(syscall.SIGURG)
				time.Sleep(50 * time.Microsecond)
			}
		}
		if exit, isExit := err.(*exec.ExitError); !isExit || exit.ExitCode() != 1 || output.String() != "launch: no such file or directory\n" {
			t.Fatalf("the launch image ended with %v and printed %q", err, output.String())
		}
	}
}

// The Go runtime of the launch image raises its own limit on open files and lowers it again ahead of its execve.
func TestLaunchUnderAListWithoutPrlimit64RestoresTheLimitOnOpenFiles(t *testing.T) {
	var list []string
	for number := range 600 {
		if uint32(number) != systemCallNumbers[runtime.GOARCH].prlimit64 {
			list = append(list, strconv.Itoa(number))
		}
	}
	output, err := exec.Command(os.Args[0], "test-command", "under-1000-open-files", os.Args[0], "launch",
		`{"allowed_system_calls": [`+strings.Join(list, ",")+`]}`, "/bin/cat", "/proc/self/limits").CombinedOutput()
	_, rest, _ := strings.Cut(string(output), "Max open files")
	if limits := strings.Fields(rest); err != nil || len(limits) == 0 || limits[0] != "1000" {
		t.Errorf("the command printed %q %v", output, err)
	}
}

// A conditional jump spans 255 instructions at most. With 60 more netlink names, the rule of socket holds more.
func TestSystemCallFilterJumpsPastARuleOfAnyLength(t *testing.T) {
	const allowed, notPermitted = 0x7fff0000, 0x00050001
	kinds := socketKinds
	t.Cleanup(func() { socketKinds = kinds })
	socketKinds = slices.Clone(socketKinds)
	for protocol := range 60 {
		socketKinds = append(socketKinds, socketKind{name: "netlink:test" + strconv.Itoa(protocol), family: syscall.AF_NETLINK, protocol: uint32(100 + protocol)})
	}
	// The name netlink alone passes every protocol of the family.
	var sockets []string
	for _, kind := range socketKinds {
		if kind.name != "netlink" {
			sockets = append(sockets, kind.name)
		}
	}
	for architecture, callNumbers := range systemCallNumbers {
		numbers := generatorNumbers(t, architecture)
		list := []int{numbers["getpid"], int(callNumbers.socket), int(callNumbers.socketpair)}
		filter := systemCallFilter(&list, &sockets, nil, callNumbers, 0, true, false, false)
		if len(filter) < 2*256 {
			t.Fatalf("%s: the filter holds %d instructions, too few for two rules past 255", architecture, len(filter))
		}
		for _, call := range []struct {
			description string
			number      int
			arguments   []uint64
			expected    uint32
		}{
			{"a listed call", numbers["getpid"], nil, allowed},
			{"a listed call whose arguments read as a refused socket", numbers["getpid"], []uint64{syscall.AF_INET, syscall.SOCK_RAW, 0}, allowed},
			{"an unlisted call", numbers["getuid"], nil, notPermitted},
			{"an unlisted call whose arguments read as an allowed socket", numbers["getuid"], []uint64{syscall.AF_UNIX, syscall.SOCK_STREAM, 0}, notPermitted},
			{"a socket of the last name", int(callNumbers.socket), []uint64{syscall.AF_NETLINK, syscall.SOCK_RAW, 159}, allowed},
			{"a socket outside the names", int(callNumbers.socket), []uint64{syscall.AF_NETLINK, syscall.SOCK_RAW, 160}, notPermitted},
			{"a pair of Unix streams", int(callNumbers.socketpair), []uint64{syscall.AF_UNIX, syscall.SOCK_STREAM, 0}, allowed},
			{"a pair outside the names", int(callNumbers.socketpair), []uint64{syscall.AF_NETLINK, syscall.SOCK_RAW, 160}, notPermitted},
		} {
			if result := filterResult(t, filter, callNumbers.architecture, uint32(call.number), call.arguments...); result != call.expected {
				t.Errorf("%s: %s gave %#x in place of %#x", architecture, call.description, result, call.expected)
			}
		}
	}
}

// generatorNumbers reads each architecture's table of numbers.go, which ends at its first closing brace line.
func generatorNumbers(t *testing.T, architecture string) map[string]int {
	content, err := os.ReadFile("../generator/systemcallnumbers/numbers.go")
	if err != nil {
		t.Fatal(err)
	}
	_, table, _ := strings.Cut(string(content), `"`+architecture+`": {`)
	table, _, _ = strings.Cut(table, "\n\t},")
	numbers := map[string]int{}
	for _, match := range regexp.MustCompile(`"(\w+)":\s+(\d+)`).FindAllStringSubmatch(table, -1) {
		numbers[match[1]], _ = strconv.Atoi(match[2])
	}
	return numbers
}

// The generator writes the init's table of the built architecture from the numbers of its own.
func TestNamedSystemCallsMatchTheGeneratorsTable(t *testing.T) {
	if numbers := generatorNumbers(t, runtime.GOARCH); !maps.Equal(systemCallNumbersByName, numbers) {
		t.Errorf("system-call-numbers_%s.go holds %d names, and the generator's table holds %d or other numbers", runtime.GOARCH, len(systemCallNumbersByName), len(numbers))
	}
}

// The generator's table holds the number that each architecture gives a name.
func TestRefusedCallNumbersMatchTheGeneratorsTable(t *testing.T) {
	for architecture := range systemCallNumbers {
		numbers := generatorNumbers(t, architecture)
		for _, refused := range refusedCalls {
			expected, known := numbers[refused.name]
			if number, has := refused.numbers[systemCallNumbers[architecture].architecture]; has != known || known && int(number) != expected {
				t.Errorf("%s: %s has the number %d, and the generator's table holds %d", architecture, refused.name, number, expected)
			}
		}
		if highest := slices.Max(slices.Collect(maps.Values(numbers))); highest != highestSystemCall {
			t.Errorf("%s: the generator's table ends at %d", architecture, highest)
		}
	}
}
