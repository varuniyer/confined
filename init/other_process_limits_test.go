package main

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"syscall"
	"testing"
	"unsafe"
)

// The test binary under the argument limits-command runs the named command and exits.
func init() {
	if len(os.Args) < 3 || os.Args[1] != "limits-command" {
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
	}
	os.Exit(0)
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

func launchCommandOfTest(t *testing.T, settings string, arguments ...string) string {
	output, err := exec.Command(os.Args[0], append([]string{"launch", settings, os.Args[0]}, arguments...)...).CombinedOutput()
	if err != nil {
		t.Errorf("the launch with %s: %v %s", settings, err, output)
	}
	return string(output)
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
		if output := launchCommandOfTest(t, settings, "limits-command", "limits", number); output != "own: <nil>\nown set: <nil>\nother: operation not permitted\nother set: operation not permitted\n" {
			t.Errorf("with %s the process printed %q", settings, output)
		}
	}
	if output := launchCommandOfTest(t, `{"disabled_defaults": ["other_process_limits_block"]}`, "limits-command", "limits", number); output != "own: <nil>\nown set: <nil>\nother: <nil>\nother set: <nil>\n" {
		t.Errorf("without the default the process printed %q", output)
	}
}
