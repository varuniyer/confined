package main

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

// The test binary under the argument tasks-command runs the named command and exits.
func init() {
	if len(os.Args) < 3 || os.Args[1] != "tasks-command" {
		return
	}
	report := func(name string, err error) { fmt.Printf("%s: %v\n", name, err) }
	switch os.Args[2] {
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
		report("a program", exec.Command("/proc/self/exe", "tasks-command", "nothing").Run())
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

func TestConfigurationRefusesWhatTheNewSettingsCannotHold(t *testing.T) {
	for content, expected := range map[string]string{
		`{"services": [{"name": "a", "command": ["/bin/true"], "tasks_max": 0}]}`: `a: tasks_max is "max" or a number of 1 or more`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "tasks_max": 1}]}`: "",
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

func TestMemoryFilesAreNotExecutable(t *testing.T) {
	// The sysctl of a PID namespace takes CAP_SYS_ADMIN of the machine's first user namespace.
	if os.Getuid() != 0 || inUserNamespace() {
		t.Skip("writing vm.memfd_noexec takes user 0 outside a user namespace")
	}
	command := exec.Command(os.Args[0], "tasks-command", "memory-files")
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
	})
	directory := performAsPID1(t, os.Args[0], `{"services": [
		{"name": "few", "tasks_max": 32, "wait": true, "command": ["`+os.Args[0]+`", "tasks-command", "tasks"], "environment": ["GOMAXPROCS=1"]},
		{"name": "whole", "memory_max": "64M", "command": ["`+os.Args[0]+`", "tasks-command", "fill-in-child"]},
		{"name": "last", "wait": true, "command": `+testCommandList("touch-after-lines", "1", "whole: ended", "done")+`}]}`)
	logged := string(read(directory + "/logged"))
	if !strings.Contains(logged, "few: true true 32 1\n") {
		t.Errorf("the init logged %q", logged)
	}
	if _, err := os.Stat(directory + "/survived"); err == nil || !strings.Contains(logged, "whole: ended with status -1\n") {
		t.Errorf("the service outlived its child, and the init logged %q", logged)
	}
}
