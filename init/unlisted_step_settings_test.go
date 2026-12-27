package main

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

func init() {
	// probe-step tries what a step's lists cover. Its arguments are addresses to dial.
	testCommands["probe-step"] = func(arguments []string) {
		status := read("/proc/self/status")
		_, err := os.ReadFile("/etc/confined.json")
		reportAttempt("read", err)
		reportAttempt("write", os.WriteFile("/etc/probe", nil, 0o644))
		attemptSocket("unix socket", syscall.AF_UNIX, syscall.SOCK_STREAM)
		attemptSocket("tcp socket", syscall.AF_INET, syscall.SOCK_STREAM)
		for _, address := range arguments {
			if strings.HasPrefix(address, "@") {
				attemptDial("unix", address)
			} else {
				attemptDial("tcp4", address)
			}
		}
		// Standard output is a pipe, so TCGETS answers that wherever the filter lets the call through.
		_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, 1, 0x5401, uintptr(unsafe.Pointer(&[64]byte{})))
		reportAttempt("ioctl", errno)
		reportAttempt("signal to PID 1", syscall.Kill(1, 0))
		// The status is empty where the root lacks /proc.
		fmt.Print(linesContaining(status, "NoNewPrivs:"), linesContaining(status, "Seccomp:"), linesContaining(status, "CapEff:"))
	}
	testCommands["mount-and-write"] = func(arguments []string) {
		err := syscall.Mount("tmpfs", arguments[0], "tmpfs", 0, "")
		reportAttempt("mount", err)
		if err == nil {
			write(arguments[0]+"/mounted", "")
		}
	}
	testCommands["print-presence"] = func(arguments []string) {
		_, err := os.Stat(arguments[0])
		reportAttempt("present", err)
	}
	testCommands["probe-listen"] = func(arguments []string) {
		for _, port := range arguments {
			listener, err := net.Listen("tcp4", "127.0.0.1:"+port)
			if err == nil {
				listener.Close()
			}
			reportAttempt("listen "+port, err)
		}
	}
}

const anyPaths = `"read_paths": "any", "write_paths": "any", "execute_paths": "any", "connect_unix_paths": "any"`

// doneStep makes the file that performAsPID1 waits for.
const doneStep = `{"run_command": ["/bin/touch", "done"], ` + anyPaths + `}`

// stepLines returns the lines that the step's command of the name printed, without the log's prefix.
func stepLines(t *testing.T, directory string) string {
	logged, err := os.ReadFile(directory + "/logged")
	if err != nil {
		t.Fatal(err)
	}
	var lines strings.Builder
	for line := range strings.Lines(string(logged)) {
		if _, printed, cut := strings.Cut(line, ": "+os.Args[0]+": "); cut {
			lines.WriteString(printed)
		}
	}
	return lines.String()
}

func TestInitDeniesAStepWhatItLeavesOut(t *testing.T) {
	if os.Getuid() == 0 {
		listenOn(t, "tcp4", "127.0.0.1:48221")
		listenOn(t, "tcp4", "127.0.0.1:48222")
		// The listener stands for a daemon outside the step's domain.
		listener, err := net.Listen("unix", "@confined-step-probe")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { listener.Close() })
	}
	probe := testCommandList("probe-step", "127.0.0.1:48221", "127.0.0.1:48222", "@confined-step-probe")
	directory := performAsPID1(t, os.Args[0], `{"steps": [{"run_command": `+probe+`},
		{"run_command": `+probe+`, "read_paths": ["/etc", "/proc"], "allowed_sockets": ["unix", "tcp4"], "connect_tcp_ports": [48221], "destinations": "any", "allowed_ioctls": [21505]},
		{"run_command": `+probe+`, "read_paths": ["/proc"], "capabilities": ["CAP_SYS_ADMIN"]}, `+doneStep+`]}`, "deny-by-default")
	denied := `read: open /etc/confined.json: no such file or directory
write: open /etc/probe: no such file or directory
unix socket: operation not permitted
tcp socket: operation not permitted
connect 127.0.0.1:48221: dial tcp4 127.0.0.1:48221: socket: operation not permitted
connect 127.0.0.1:48222: dial tcp4 127.0.0.1:48222: socket: operation not permitted
connect @confined-step-probe: dial unix @confined-step-probe: socket: operation not permitted
ioctl: operation not permitted
signal to PID 1: allowed
`
	// CAP_SYS_ADMIN keeps the step out of no-new-privileges, and it keeps the default filter.
	if got := stepLines(t, directory); got != denied+`read: allowed
write: open /etc/probe: read-only file system
unix socket: allowed
tcp socket: allowed
connect 127.0.0.1:48221: allowed
connect 127.0.0.1:48222: dial tcp4 127.0.0.1:48222: connect: permission denied
connect @confined-step-probe: allowed
ioctl: inappropriate ioctl for device
signal to PID 1: allowed
NoNewPrivs:	1
Seccomp:	2
CapEff:	0000000000000000
`+strings.Replace(denied, "signal to PID 1: allowed\n", "signal to PID 1: allowed\nNoNewPrivs:\t0\nSeccomp:\t2\nCapEff:\t0000000000200000\n", 1) {
		t.Errorf("the steps printed\n%s", got)
	}
}

func TestInitKeepsTheMountOfAStepThatLiftsItsPathLists(t *testing.T) {
	target := t.TempDir()
	if err := os.Chmod(target, 0o755); err != nil {
		t.Fatal(err)
	}
	mountAndWrite := testCommandList("mount-and-write", target)
	directory := performAsPID1(t, os.Args[0], `{"steps": [{"run_command": `+mountAndWrite+`, "capabilities": ["CAP_SYS_ADMIN"], "read_paths": ["`+target+`"]},
		{"run_command": `+mountAndWrite+`, "capabilities": ["CAP_SYS_ADMIN"], `+anyPaths+`},
		{"run_command": `+testCommandList("print-presence", target+"/mounted")+`, `+anyPaths+`}, `+doneStep+`]}`, "deny-by-default")
	if got := stepLines(t, directory); got != "mount: operation not permitted\nmount: allowed\npresent: allowed\n" {
		t.Errorf("the steps printed %q", got)
	}
	// An empty connect_unix_paths alone handles a filesystem access too, so it also keeps a step from mounting.
	output, err := launchedOutput(t, `{"connect_unix_paths": [], "outside_domains": true, "capabilities": ["CAP_SYS_ADMIN"]}`, "test-command", "mount-and-write", t.TempDir())
	if err != nil || output != "mount: operation not permitted\n" {
		t.Errorf("a step with connect_unix_paths alone printed %q %v", output, err)
	}
}

func TestInitAnswersTheListensOfAStepThatListsPorts(t *testing.T) {
	directory := performAsPID1(t, os.Args[0], `{"steps": [{"run_command": `+testCommandList("probe-listen", "48223", "48224")+`,
		"allowed_sockets": ["tcp4"], "bind_tcp_ports": [48223], "destinations": "any", "read_paths": ["/proc"]}, `+doneStep+`]}`, "deny-by-default")
	if got := stepLines(t, directory); !strings.HasPrefix(got, "listen 48223: allowed\nlisten 48224: ") || strings.Contains(got, "48224: allowed") {
		t.Errorf("the step printed %q", got)
	}
}

func TestInitRunsAStepWithCapSysAdminUnderItsListOfSystemCalls(t *testing.T) {
	calls := []string{}
	for number := 0; number <= highestSystemCall; number++ {
		// The launch image takes the capabilities ahead of the filter, so the list leaves out capset.
		if number != syscall.SYS_CAPSET {
			calls = append(calls, strconv.Itoa(number))
		}
	}
	directory := performAsPID1(t, os.Args[0], `{"steps": [{"run_command": `+testCommandList("print-presence", "/")+`, "capabilities": ["CAP_SYS_ADMIN"],
		"allowed_system_calls": [`+strings.Join(calls, ", ")+`], `+anyPaths+`}, `+doneStep+`]}`, "deny-by-default")
	if got := stepLines(t, directory); got != "present: allowed\n" {
		t.Errorf("the step printed %q", got)
	}
}

func TestAStepRefusesWhatTheInitCannotGiveIt(t *testing.T) {
	for content, reason := range map[string]string{
		`{"steps": [{"run_command": ["/bin/true"], "read_paths": "any"}]}`:                                                              "for all of",
		`{"steps": [{"run_command": ["/bin/true"], "allowed_sockets": ["tcp4"]}]}`:                                                      "destinations of each step",
		`{"steps": [{"run_command": ["/bin/true"], "allowed_sockets": "any"}]}`:                                                         "destinations of each step",
		`{"steps": [{"run_command": ["/bin/true"], "destinations": []}]}`:                                                               "destinations of each step",
		`{"steps": [{"run_command": ["/bin/true"], "allowed_system_calls": []}]}`:                                                       "one number or more",
		`{"steps": [{"execute_again": true, "read_paths": []}]}`:                                                                        "stand with a run_command",
		`{"steps": [{"execute_again": true, "destinations": "any"}]}`:                                                                   "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "memory_max": "max", "private_network_namespace": {"read_paths": []}}]}`: "read_paths",
		`{"services": [{"name": "a", "command": ["/bin/true"], "memory_max": "max", "limited_listen": [{"connect_tcp_ports": []}]}]}`:   "connect_tcp_ports",
	} {
		err := loadDenied(t, content)
		if err == nil || !strings.Contains(err.Error(), reason) {
			t.Errorf("%s: want %q, got %v", content, reason, err)
		}
	}
	if err := loadDenied(t, `{"steps": [{"run_command": ["/bin/true"], "allowed_sockets": "any", "destinations": "any", "allowed_system_calls": "any"}]}`); err != nil {
		t.Error(err)
	}
}
