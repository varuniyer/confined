package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// The test binary under the argument scheduling-command schedules threads and process groups and exits.
func init() {
	if len(os.Args) < 3 || os.Args[1] != "scheduling-command" {
		return
	}
	switch os.Args[2] {
	case "wait":
		time.Sleep(30 * time.Second)
	// The command takes the number of a process outside its cgroup, which leads a process group.
	case "schedule":
		other, _ := strconv.Atoi(os.Args[3])
		// A further argument names the file that takes the results.
		if len(os.Args) > 4 {
			file, err := os.Create(os.Args[4])
			must(err)
			os.Stdout = file
		}
		threads := make(chan int)
		go func() {
			runtime.LockOSThread()
			threads <- syscall.Gettid()
			select {}
		}()
		child := exec.Command(os.Args[0], "scheduling-command", "wait")
		must(child.Start())
		defer child.Process.Kill()
		for _, target := range []struct {
			name  string
			group bool
			which uint32
			who   int
		}{{name: "number 0"}, {name: "own number", who: os.Getpid()}, {name: "own thread", who: <-threads},
			{name: "child", who: child.Process.Pid}, {name: "other", who: other},
			{name: "group", group: true, which: 1, who: other}, {name: "user", group: true, which: 2, who: 12345}} {
			var results []string
			for _, call := range schedulingCalls {
				// A group or user form is one of setpriority and ioprio_set, whose values follow PRIO_PROCESS 0 and IOPRIO_WHO_PROCESS 1.
				if target.group && call.processForm == nil {
					continue
				}
				result := "permitted"
				if err := schedule(call, target.which, target.who); err != 0 {
					result = err.Error()
				}
				results = append(results, result)
			}
			fmt.Printf("%s: %s\n", target.name, strings.Join(slices.Compact(results), ", "))
		}
	// The command runs the next one under a filter with a listener, as a confined service's does.
	case "nested":
		runtime.LockOSThread()
		callNumbers := systemCallNumbers[runtime.GOARCH]
		filter := stackedFilter(callNumbers)
		_, _, errno := syscall.RawSyscall(seccompNumber, 1, 1<<3, uintptr(unsafe.Pointer(&syscall.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]})))
		if errno != 0 {
			must(errno)
		}
		command, files := throughLaunch(append([]string{os.Args[0], "scheduling-command"}, os.Args[4:]...), nil, launchSettings{Capabilities: &[]string{"CAP_SYS_NICE"}}, nil, &os.Args[3])
		launched := exec.Command(command[0], command[1:]...)
		launched.ExtraFiles, launched.Stdout, launched.Stderr = files, os.Stdout, os.Stderr
		must(launched.Run())
	}
	os.Exit(0)
}

// schedule makes the call on the thread, group, or user. which counts from the process form of the call.
func schedule(call schedulingCall, which uint32, who int) syscall.Errno {
	number := uintptr(call.numbers[systemCallNumbers[runtime.GOARCH].architecture])
	var first, second, third uintptr
	// The attributes are SCHED_OTHER with the nice value 5, and the mask holds every processor.
	var attributes [48]byte
	binary.NativeEndian.PutUint32(attributes[0:], 48)
	binary.NativeEndian.PutUint32(attributes[16:], 5)
	var priority int32
	var mask [128]byte
	for index := range mask {
		mask[index] = 0xff
	}
	switch call.numbers[systemCallNumbers["arm64"].architecture] {
	case 140: // setpriority
		first, second, third = uintptr(which), uintptr(who), 5
	case 30: // ioprio_set, with the best-effort class
		first, second, third = uintptr(which+1), uintptr(who), 2<<13|4
	case 122:
		first, second, third = uintptr(who), unsafe.Sizeof(mask), uintptr(unsafe.Pointer(&mask))
	case 119:
		first, third = uintptr(who), uintptr(unsafe.Pointer(&priority))
	case 118:
		first, second = uintptr(who), uintptr(unsafe.Pointer(&priority))
	case 274:
		first, second = uintptr(who), uintptr(unsafe.Pointer(&attributes))
	}
	_, _, errno := syscall.Syscall(number, first, second, third)
	runtime.KeepAlive(&mask)
	runtime.KeepAlive(&priority)
	runtime.KeepAlive(&attributes)
	return errno
}

// schedulingReport returns the results of the schedule command, each thread target and then each other process.
func schedulingReport(own, thread, other, user string) string {
	return fmt.Sprintf("number 0: permitted\nown number: %s\nown thread: %s\nchild: %s\nother: %s\ngroup: %s\nuser: %s\n",
		own, thread, thread, other, other, user)
}

func TestInitAnswersTheSchedulingCallsOfAService(t *testing.T) {
	// The process outside the service's cgroup is PID 1.
	directory := performAsPID1(t, os.Args[0], `{"services": [{"name": "a", "wait": true, "capabilities": ["CAP_SYS_NICE"],
		"command": ["`+os.Args[0]+`", "scheduling-command", "schedule", "1", "report"]},
		{"name": "last", "wait": true, "command": ["/bin/touch", "done"]}]}`)
	const refused = "operation not permitted"
	if report := string(read(directory + "/report")); report != schedulingReport("permitted", "permitted", refused, refused) {
		t.Errorf("the service wrote %q", report)
	}
}

func TestSchedulingRulesPassTheCallerAlone(t *testing.T) {
	const allowed, notPermitted, action = 0x7fff0000, 0x00050001, 0x7fc00000
	for name, callNumbers := range systemCallNumbers {
		for _, own := range []uint32{0, 40} {
			filter := stackedFilter(callNumbers, schedulingRules(callNumbers, own, action)...)
			for _, call := range schedulingCalls {
				number := call.numbers[callNumbers.architecture]
				arguments := func(which, who uint64) []uint64 {
					if call.processForm == nil {
						return []uint64{who}
					}
					return []uint64{which, who}
				}
				form := uint64(0)
				if call.processForm != nil {
					form = uint64(*call.processForm)
				}
				expected := map[uint64]uint32{0: allowed, 40: action, 41: action, 1 << 32: allowed}
				if own == 40 {
					expected[40] = allowed
				}
				for who, result := range expected {
					if got := filterResult(t, filter, callNumbers.architecture, number, arguments(form, who)...); got != result {
						t.Errorf("%s: the call %d on %d with the own thread %d gave %#x", name, number, who, own, got)
					}
				}
				if call.processForm != nil {
					for _, which := range []uint64{form + 1, form + 2} {
						if got := filterResult(t, filter, callNumbers.architecture, number, which, 0); got != notPermitted {
							t.Errorf("%s: the form %d of the call %d gave %#x", name, which, number, got)
						}
					}
				}
			}
			if got := filterResult(t, filter, callNumbers.architecture, callNumbers.socket, 40); got != allowed {
				t.Errorf("%s: another call gave %#x", name, got)
			}
		}
	}
}

func TestLaunchedProcessSchedulesTheThreadsOfItsCgroupAlone(t *testing.T) {
	cgroup := "/sys/fs/cgroup/scheduling-test"
	if err := os.Mkdir(cgroup, 0o755); os.Getuid() != 0 || err != nil {
		t.Skip("a cgroup takes user 0 and a cgroup filesystem that it writes: ", err)
	}
	defer os.Remove(cgroup)
	defer killCgroup(cgroup)
	other := exec.Command("/bin/sleep", "30")
	other.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	defer other.Wait()
	defer other.Process.Kill()
	number := strconv.Itoa(other.Process.Pid)
	const refused = "operation not permitted"
	notified := schedulingReport("permitted", "permitted", refused, refused)
	// A process with CAP_SYS_NICE reaches the other one where the filter passes the call.
	settings := launchSettings{Capabilities: &[]string{"CAP_SYS_NICE"}}
	run := func(settings launchSettings, cgroup *string, cloneFlags uintptr, command ...string) string {
		arguments, files := throughLaunch(append([]string{os.Args[0], "scheduling-command"}, command...), nil, settings, nil, cgroup)
		launched := exec.Command(arguments[0], arguments[1:]...)
		launched.ExtraFiles, launched.WaitDelay = files, 5*time.Second
		launched.SysProcAttr = &syscall.SysProcAttr{Cloneflags: cloneFlags}
		content, err := launched.CombinedOutput()
		for _, file := range files {
			file.Close()
		}
		if err != nil {
			t.Errorf("the launch: %v", err)
		}
		return string(content)
	}
	if got := run(settings, &cgroup, 0, "schedule", number); got != notified {
		t.Errorf("with notifications the process printed %q", got)
	}
	if got := run(settings, &cgroup, syscall.CLONE_NEWPID, "schedule", number); got != notified {
		t.Errorf("in a PID namespace the process printed %q", got)
	}
	alone := schedulingReport("permitted", refused, refused, refused)
	if got := run(settings, nil, 0, "schedule", number); got != alone {
		t.Errorf("without notifications the process printed %q", got)
	}
	// The outer command installs a filter and launches the inner one, which takes these capabilities.
	if got := run(launchSettings{Capabilities: &[]string{"CAP_SYS_ADMIN", "CAP_SETPCAP", "CAP_SYS_NICE"},
		defaultSettings: defaultSettings{DisabledDefaults: &[]string{otherProcessSchedulingBlockDefault}}}, nil, 0, "nested", cgroup, "schedule", number); got != alone {
		t.Errorf("under another listener the process printed %q", got)
	}
	settings.DisabledDefaults = &[]string{otherProcessSchedulingBlockDefault}
	if got := run(settings, &cgroup, 0, "schedule", number); got != schedulingReport("permitted", "permitted", "permitted", "no such process") {
		t.Errorf("without the default the process printed %q", got)
	}
}
