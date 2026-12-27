package main

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// The number is RNDGETENTCNT, which every kernel answers on /dev/urandom.
const entropyCountRequest = 0x80045200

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

// RNDGETENTCNT is listed, and TCGETS 0x5401 is another request.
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
		if output, err := launchedOutput(t, settings, ioctls...); err != nil || output != "errno 0\noperation not permitted\n" {
			t.Errorf("under %.80s the process printed %q %v", settings, output, err)
		}
	}
	if output, err := launchedOutput(t, `{"allowed_ioctls": []}`, ioctls...); err != nil || output != "operation not permitted\noperation not permitted\n" {
		t.Errorf("under an empty list the process printed %q %v", output, err)
	}
}
