package main

import (
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

// The number is RNDGETENTCNT, which every kernel answers on /dev/urandom.
const entropyCountRequest = 0x80045200

func init() {
	// connect-unix prints the outcome of a connection to each stream socket, or of a datagram to each path
	// that ends in ".datagram".
	testCommands["connect-unix"] = func(paths []string) {
		for _, path := range paths {
			network := "unix"
			if strings.HasSuffix(path, ".datagram") {
				network = "unixgram"
			}
			var err error
			if network == "unix" {
				_, err = net.Dial(network, path)
			} else {
				var socket int
				socket, err = syscall.Socket(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
				must(err)
				err = syscall.Sendto(socket, []byte("x"), 0, &syscall.SockaddrUnix{Name: path})
			}
			fmt.Println(errors.Is(err, syscall.EACCES), err == nil)
		}
	}
	testCommands["connect-own-socket"] = func(arguments []string) {
		listener, err := net.Listen("unix", arguments[0])
		must(err)
		_, err = net.Dial("unix", listener.Addr().String())
		fmt.Println(err)
	}
	testCommands["device-ioctls"] = func(arguments []string) {
		device, err := syscall.Open(arguments[0], syscall.O_RDWR, 0)
		if err != nil {
			fmt.Println(err)
			return
		}
		for _, argument := range arguments[1:] {
			request, err := strconv.ParseUint(argument, 0, 32)
			must(err)
			var result [64]byte
			_, _, errno := syscall.RawSyscall(syscall.SYS_IOCTL, uintptr(device), uintptr(request), uintptr(unsafe.Pointer(&result)))
			fmt.Println(errno)
		}
	}
	testCommands["report-descriptors"] = func(arguments []string) {
		var open []int
		for descriptor := 3; descriptor < 100; descriptor++ {
			var status syscall.Stat_t
			if syscall.Fstat(descriptor, &status) == nil && status.Mode&syscall.S_IFMT == syscall.S_IFIFO {
				open = append(open, descriptor)
			}
		}
		_, set := os.LookupEnv(reportVariable)
		write(arguments[0], fmt.Sprintln(set, open))
	}
}

// launchedOutput launches the test binary, whose first argument names the kind of command that it runs.
func launchedOutput(t *testing.T, settings, kind string, arguments ...string) (string, error) {
	output, err := exec.Command(os.Args[0], append([]string{"launch", settings, os.Args[0], kind}, arguments...)...).CombinedOutput()
	return string(output), err
}

func TestLaunchRequestsTheSELinuxContextForItsExec(t *testing.T) {
	// An SELinux context holds a user, a role, a type, and a level, where another security module serves another text.
	current, err := os.ReadFile("/proc/thread-self/attr/current")
	own := strings.TrimRight(string(current), "\x00\n")
	if err == nil && strings.Count(own, ":") < 3 {
		t.Skipf("the kernel serves the context %q, which is not one of SELinux", own)
	}
	file := t.TempDir() + "/context"
	command := []string{"copy", file, "/proc/self/attr/current"}
	if err != nil {
		// Without SELinux the launch passes the context over.
		if output, err := launchedOutput(t, `{"selinux_context": "system_u:system_r:confined_test_absent_t:s0"}`, "test-command", command...); err != nil {
			t.Errorf("without SELinux the launch gave %q %v", output, err)
		}
		return
	}
	if output, err := launchedOutput(t, `{"selinux_context": "`+own+`"}`, "test-command", command...); err != nil || strings.TrimRight(string(read(file)), "\x00\n") != own {
		t.Errorf("under its own context %q the command ran as %q, and the launch gave %q %v", own, read(file), output, err)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	// The kernel refuses a context whose type the policy lacks, and the launch ends before its exec.
	output, err := launchedOutput(t, `{"selinux_context": "system_u:system_r:confined_test_absent_t:s0"}`, "test-command", command...)
	if _, statErr := os.Stat(file); err == nil || output != "launch: selinux_context: write /proc/thread-self/attr/exec: invalid argument\n" || statErr == nil {
		t.Errorf("under a context that the policy lacks the launch gave %q %v, and the command's file gave %v", output, err, statErr)
	}
}

func TestLaunchedProcessReachesTheSocketsOfListedDirectoriesAlone(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("a new mount namespace takes user 0")
	}
	// A directory named after the test can pass the length of a socket's path.
	directories := [2]string{}
	for index := range directories {
		directory, err := os.MkdirTemp("", "")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(directory) })
		directories[index] = directory
	}
	allowed, other := directories[0], directories[1]
	for _, path := range []string{allowed + "/stream", other + "/stream"} {
		listener, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
	}
	for _, path := range []string{allowed + "/x.datagram", other + "/x.datagram"} {
		socket, err := net.ListenPacket("unixgram", path)
		if err != nil {
			t.Fatal(err)
		}
		defer socket.Close()
	}
	sockets := []string{"connect-unix", allowed + "/stream", other + "/stream", allowed + "/x.datagram", other + "/x.datagram"}
	const permitted, denied = "false true\n", "true false\n"
	listed := `"connect_unix_paths": ["` + allowed + `"]`
	for settings, expected := range map[string]string{
		`{` + listed + `}`: permitted + denied + permitted + denied,
		// Each socket lies inside a read path, so the Landlock domain alone keeps the process from it.
		`{` + listed + `, "read_paths": ["` + other + `", "/etc"]}`: permitted + denied + permitted + denied,
		`{"read_paths": ["` + allowed + `", "` + other + `"]}`:      denied + denied + denied + denied,
		`{"write_paths": ["` + allowed + `", "` + other + `"]}`:     denied + denied + denied + denied,
		`{"connect_unix_paths": []}`:                                denied + denied + denied + denied,
		`{}`:                                                        permitted + permitted + permitted + permitted,
	} {
		if output, err := launchedOutput(t, settings, "test-command", sockets...); err != nil || output != expected {
			t.Errorf("under %s the process printed %q %v in place of %q", settings, output, err, expected)
		}
	}
	writable := t.TempDir()
	if output, err := launchedOutput(t, `{"write_paths": ["`+writable+`"]}`, "test-command", "connect-own-socket", writable+"/own"); err != nil || output != "<nil>\n" {
		t.Errorf("a connection to a socket of the domain itself gave %q %v", output, err)
	}
	if output, err := launchedOutput(t, `{"connect_unix_paths": ["`+allowed+`/stream"]}`, "test-command", sockets...); err == nil || !strings.Contains(output, "lists directories") {
		t.Errorf("a socket in place of a directory gave %q %v", output, err)
	}
}

func TestLaunchedProcessWritesBelowAListedRootDirectory(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("a new mount namespace takes user 0")
	}
	settings := `{"read_paths": ["/"], "write_paths": ["/"], "execute_paths": ["/"]}`
	if output, err := launchedOutput(t, settings, "test-command", "connect-own-socket", t.TempDir()+"/own"); err != nil || output != "<nil>\n" {
		t.Errorf("a socket made below the listed root directory gave %q %v", output, err)
	}
}

func TestConnectUnixPathsFailsOnAnOlderKernel(t *testing.T) {
	if _, err := socketPathAccess(&[]string{}, false, 8); err == nil {
		t.Error("connect_unix_paths passed under version 8")
	}
	for _, restrictsFiles := range []bool{false, true} {
		if access, err := socketPathAccess(nil, restrictsFiles, 8); access != 0 || err != nil {
			t.Errorf("without the setting version 8 gave %d %v", access, err)
		}
	}
}

func TestLaunchedProcessWithAPathListUsesItsListedDevicesAlone(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("a new mount namespace takes user 0")
	}
	ioctls := []string{"device-ioctls", "/dev/urandom", strconv.Itoa(entropyCountRequest)}
	for settings, expected := range map[string]string{
		`{"read_paths": ["/etc"], "devices": ["/dev/urandom"]}`: "errno 0\n",
		// The device is in the root and open for writing, and only devices grants its ioctls.
		`{"write_paths": ["/dev/urandom"]}`:        "permission denied\n",
		`{"read_paths": ["/etc", "/dev/urandom"]}`: "permission denied\n",
		`{"read_paths": ["/etc"]}`:                 "no such file or directory\n",
	} {
		if output, err := launchedOutput(t, settings, "test-command", ioctls...); err != nil || output != expected {
			t.Errorf("under %s the process printed %q %v in place of %q", settings, output, err, expected)
		}
	}
}

func TestIoctlFilter(t *testing.T) {
	const allowed, notPermitted, killed = 0x7fff0000, 0x00050001, 0x80000000
	callNumbers := systemCallNumbers[runtime.GOARCH]
	requests := []uint32{0x5412, 0x541c}
	for request := range uint32(1000) {
		requests = append(requests, 0x1000+request)
	}
	filter := ioctlFilter(requests, callNumbers)
	for _, call := range []struct {
		description string
		number      uint32
		request     uint64
		expected    uint32
	}{
		{"the first listed request", callNumbers.ioctl, 0x1000, allowed},
		{"the last listed request", callNumbers.ioctl, 0x1000 + 999, allowed},
		{"a listed request with bits above the low word", callNumbers.ioctl, 0x700001000, allowed},
		{"an unlisted request", callNumbers.ioctl, 0x1000 + 1000, notPermitted},
		{"a listed TIOCSTI", callNumbers.ioctl, 0x5412, notPermitted},
		{"a listed TIOCLINUX", callNumbers.ioctl, 0x541c, notPermitted},
		{"an x32 ioctl", 0x40000000 | 514, 0x1000, notPermitted},
		{"io_uring_setup", 425, 0, notPermitted},
		{"another call", callNumbers.write, 0, allowed},
	} {
		if result := filterResult(t, filter, callNumbers.architecture, call.number, 0, call.request); result != call.expected {
			t.Errorf("%s gave %#x in place of %#x", call.description, result, call.expected)
		}
	}
	if result := filterResult(t, filter, callNumbers.architecture^1, callNumbers.write); result != killed {
		t.Errorf("a call of another architecture gave %#x", result)
	}
}

func TestLaunchedProcessMakesTheListedIoctlsAlone(t *testing.T) {
	long := strconv.Itoa(entropyCountRequest)
	for request := range 1500 {
		long += "," + strconv.Itoa(0x100000+request)
	}
	ioctls := []string{"device-ioctls", "/dev/urandom", strconv.Itoa(entropyCountRequest), "0x5401"}
	list := `"allowed_ioctls": [` + long + `]`
	for _, settings := range []string{
		`{` + list + `}`,
		`{` + list + `, "allowed_system_calls": [` + everySystemCall + `]}`,
		`{` + list + `, "disabled_defaults": ["system_call_filter"]}`,
		`{` + list + `, "read_paths": ["/etc"], "devices": ["/dev/urandom"]}`,
	} {
		if strings.Contains(settings, "read_paths") && os.Getuid() != 0 {
			continue
		}
		if output, err := launchedOutput(t, settings, "test-command", ioctls...); err != nil || output != "errno 0\noperation not permitted\n" {
			t.Errorf("under %.80s the process printed %q %v", settings, output, err)
		}
	}
	if output, err := launchedOutput(t, `{"allowed_ioctls": []}`, "test-command", ioctls...); err != nil || output != "operation not permitted\noperation not permitted\n" {
		t.Errorf("under an empty list the process printed %q %v", output, err)
	}
}

func TestInitFailsTheStartOfAServiceWhoseLaunchFails(t *testing.T) {
	directory := performAsPID1(t, os.Args[0], `{"services": [
		{"name": "broken", "command": ["/bin/true"], "read_paths": ["/nonexistent"]},
		{"name": "fine", "wait": true, "command": `+testCommandList("report-descriptors", "descriptors")+`},
		{"name": "last", "wait": true, "command": ["/bin/touch", "done"]}]}`)
	logged, err := os.ReadFile(directory + "/logged")
	if err != nil {
		t.Fatal(err)
	}
	if line := "confined: broken: the first start failed: launch: the minimal root: /nonexistent: "; !strings.Contains(string(logged), line) || strings.Contains(string(logged), "broken: ended") || strings.Contains(string(logged), "fine: the") {
		t.Errorf("the init logged %q, which lacks %q or reports another service", logged, line)
	}
	// The report's pipe and variable end with the launch image.
	if report, err := os.ReadFile(directory + "/descriptors"); err != nil || string(report) != "false []\n" {
		t.Errorf("the service reported %q %v", report, err)
	}
}

func TestRefusedFileSettings(t *testing.T) {
	for content, expected := range map[string]string{
		`{"services": [{"name": "a", "command": ["/bin/true"], "connect_unix_paths": ["run"]}]}`:                 "other than an absolute path",
		`{"services": [{"name": "a", "command": ["/bin/true"], "allowed_ioctls": [4294967296]}]}`:                "uint32",
		`{"services": [{"name": "a", "command": ["/bin/true"], "outside_domains": true, "allowed_ioctls": []}]}`: "outside_domains",
		`{"drop_privileges": {"user_number": 1, "group_number": 1, "connect_unix_paths": []}}`:                   "connect_unix_paths",
		`{"services": [{"name": "a", "command": ["/bin/true"], "connect_unix_paths": ["/run"]}]}`:                "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "allowed_ioctls": [0, 4294967295]}]}`:             "",
	} {
		var settings configuration
		err := jsonv2.Unmarshal([]byte(content), &settings)
		if err == nil {
			err = settings.refusal()
		}
		if expected == "" && err != nil || expected != "" && (err == nil || !strings.Contains(err.Error(), expected)) {
			t.Errorf("%s gave %v in place of %q", content, err, expected)
		}
	}
}
