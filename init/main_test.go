package main

import (
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The test binary becomes the init when a test runs it with RUN_AS_INIT.
func TestMain(m *testing.M) {
	if os.Getenv("RUN_AS_INIT") != "" {
		main()
	}
	os.Exit(m.Run())
}

// performAsPID1 runs the test binary as PID 1 of a new PID namespace, which bounds the signals of an init
// that fails. A shell with umask 0 first places the configuration at /etc/confined.json of a new mount
// namespace. It returns the init's working directory once a step of the configuration has made done there.
func performAsPID1(t *testing.T, configuration string, arguments ...string) string {
	if os.Getuid() != 0 {
		t.Skip("a new PID namespace and a mount take user 0")
	}
	directory := t.TempDir()
	if err := os.WriteFile(directory+"/confined.json", []byte(configuration), 0o644); err != nil {
		t.Fatal(err)
	}
	shell := exec.Command("/bin/sh", append([]string{"-c", `umask 0 && mount -t tmpfs tmpfs /etc && cp confined.json /etc/confined.json && exec setpriv --bounding-set -sys_admin,-sys_boot "$0" "$@"`, os.Args[0]}, arguments...)...)
	// Without CAP_SYS_ADMIN and CAP_SYS_BOOT, an init that fails leaves the root filesystem writable.
	shell.Dir = directory
	shell.Env = []string{"RUN_AS_INIT=1"}
	shell.Stderr = os.Stderr
	shell.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWPID, Unshareflags: syscall.CLONE_NEWNS}
	if err := shell.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		shell.Process.Kill()
		shell.Wait()
	})
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(directory + "/done"); err == nil {
			return directory
		}
		if time.Now().After(deadline) {
			t.Fatal("the init made no done file")
		}
	}
}

func TestStepInheritsUmask022(t *testing.T) {
	directory := performAsPID1(t, `{"steps": [{"run": ["/bin/touch", "done"]}]}`)
	made, err := os.Stat(directory + "/done")
	if err != nil {
		t.Fatal(err)
	}
	if mode := made.Mode().Perm(); mode != 0o644 {
		t.Errorf("a step under umask 0 at the init's start made a file with mode %o", mode)
	}
}

// The argument is a word that a kernel command line can pass to PID 1.
func TestPID1IgnoresAnArgumentAndContinuesAfterAReexec(t *testing.T) {
	directory := performAsPID1(t, `{"steps": [{"run": ["/bin/sh", "-c", "echo performed >> first-step"]}, {"reexec": true}, {"run": ["/bin/touch", "done"]}]}`, "no_timer_check")
	performed, err := os.ReadFile(directory + "/first-step")
	if err != nil {
		t.Fatal(err)
	}
	if string(performed) != "performed\n" {
		t.Errorf("the first step wrote %q", performed)
	}
}

// launchedStatus returns /proc/self/status of a cat that the launch image of the test binary becomes.
func launchedStatus(t *testing.T, settings string) string {
	launched := exec.Command(os.Args[0], "launch", settings, "/bin/cat", "/proc/self/status")
	launched.Env = []string{"RUN_AS_INIT=1"}
	launched.Stderr = os.Stderr
	status, err := launched.Output()
	if err != nil {
		t.Fatal(err)
	}
	return string(status)
}

func TestLaunchWithIdsEmptiesEveryCapabilitySet(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("taking ids takes user 0")
	}
	status := launchedStatus(t, `{"user_id": 1001, "group_id": 1002}`)
	for _, line := range []string{"Uid:\t1001\t1001\t1001\t1001", "Gid:\t1002\t1002\t1002\t1002", "CapInh:\t0000000000000000", "CapPrm:\t0000000000000000",
		"CapEff:\t0000000000000000", "CapBnd:\t0000000000000000", "CapAmb:\t0000000000000000", "NoNewPrivs:\t1"} {
		if !strings.Contains(status, "\n"+line+"\n") {
			t.Errorf("the status of a launch with ids lacks the line %q", line)
		}
	}
}

func TestLaunchWithoutIdsKeepsTheBoundingSet(t *testing.T) {
	own, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	line := regexp.MustCompile(`\nCapBnd:\t[0-9a-f]+\n`)
	if launched, kept := line.FindString(launchedStatus(t, `{}`)), line.FindString(string(own)); launched != kept {
		t.Errorf("a launch without ids runs with %q and the test with %q", launched, kept)
	}
}
