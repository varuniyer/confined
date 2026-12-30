package main

import (
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const powerOffLine = "confined: signal: SIGUSR1 powers the machine off\n"

// initEnd returns the wait status of the init of performAsPID1 once it has ended. The kernel ends the init of a
// PID namespace with SIGINT at a power-off and with SIGHUP at a restart.
func initEnd(t *testing.T, limit time.Duration) syscall.WaitStatus {
	t.Helper()
	var status syscall.WaitStatus
	for deadline := time.Now().Add(limit); ; time.Sleep(10 * time.Millisecond) {
		if pid, err := syscall.Wait4(initProcessNumber, &status, syscall.WNOHANG, nil); pid == initProcessNumber {
			return status
		} else if err != nil || time.Now().After(deadline) {
			t.Fatalf("the init ran on for %v: %v", limit, err)
		}
	}
}

func TestSIGUSR1EndsTheServicesMountsEachFilesystemReadOnlyAndPowersTheMachineOff(t *testing.T) {
	// The kernel lists the mount to the init with its space and its backslash as octal numbers.
	directory := performAsPID1(t, os.Args[0], `{"steps": [{"mount": {"source": "tmpfs", "target": "/etc/a \\ mount", "filesystem": "tmpfs"}}],
		"services": [{"name": "ending", "unlimited_log": true, "command": `+testCommandList("print-at-sigterm", "done")+`}]}`)
	// The open directory keeps the filesystem for the test once the init's mount namespace has ended.
	mounted, err := os.Open("/proc/" + strconv.Itoa(initProcessNumber) + `/root/etc/a \ mount`)
	if err != nil {
		t.Fatal(err)
	}
	defer mounted.Close()
	readOnly := func() bool {
		var filesystem syscall.Statfs_t
		if err := syscall.Fstatfs(int(mounted.Fd()), &filesystem); err != nil {
			t.Fatal(err)
		}
		// ST_RDONLY is 1.
		return filesystem.Flags&1 != 0
	}
	if readOnly() {
		t.Fatal("the filesystem is read-only before the signal")
	}
	if err := syscall.Kill(initProcessNumber, syscall.SIGUSR1); err != nil {
		t.Fatal(err)
	}
	// The service prints 2000 lines at SIGTERM and ends, and the init would wait 5 seconds for a process that outlasts it.
	status := initEnd(t, 4*time.Second)
	logged, err := os.ReadFile(directory + "/logged")
	if !status.Signaled() || status.Signal() != syscall.SIGINT || !readOnly() || err != nil || !strings.Contains(string(logged), powerOffLine) || !strings.HasSuffix(string(logged), "confined: ending: 2000\n") {
		t.Errorf("the init ended with signal %v and a read-only filesystem %v, and it logged %q %v", status.Signal(), readOnly(), logged, err)
	}
}

func TestSIGUSR1DuringAStepPowersTheMachineOffAfterTheLastStep(t *testing.T) {
	sent := false
	var status syscall.WaitStatus
	whileRunning = func(directory string) {
		if _, err := os.Stat(directory + "/step-began"); err == nil && !sent {
			sent = true
			if err := syscall.Kill(initProcessNumber, syscall.SIGUSR1); err != nil {
				t.Error(err)
			}
		}
		// No step and no service makes done, so performAsPID1 returns once the init has ended.
		if pid, _ := syscall.Wait4(initProcessNumber, &status, syscall.WNOHANG, nil); pid == initProcessNumber {
			write(directory+"/done", "")
		}
	}
	t.Cleanup(func() { whileRunning = nil })
	directory := performAsPID1(t, os.Args[0], `{"steps": [{"run_command": `+testCommandList("touch-and-sleep", "step-began", "1")+`}, {"run_command": `+testCommandList("write", "last-step", "performed")+`}],
		"services": [{"name": "sleeping", "command": `+testCommandList("touch-and-sleep", "service-began", "60")+`}]}`)
	lastStep, _ := os.ReadFile(directory + "/last-step")
	logged, err := os.ReadFile(directory + "/logged")
	if !sent || !status.Signaled() || status.Signal() != syscall.SIGINT || string(lastStep) != "performed" || err != nil || !strings.Contains(string(logged), powerOffLine) {
		t.Errorf("the signal was sent %v, the init ended with signal %v after a last step that wrote %q, and it logged %q %v", sent, status.Signal(), lastStep, logged, err)
	}
}

func TestStopKillsAServiceThatOutlastsSIGTERMAndStartsNoOtherMeanwhile(t *testing.T) {
	directory := performAsPID1(t, os.Args[0], `{"services": [{"name": "periodic", "every_seconds": 1, "command": `+testCommandList("append", "runs", "x")+`},
		{"name": "outlasting", "command": `+testCommandList("ignore-sigterm-and-sleep", "done")+`}]}`)
	sent := time.Now()
	if err := syscall.Kill(initProcessNumber, syscall.SIGUSR1); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if logged, _ := os.ReadFile(directory + "/logged"); strings.Contains(string(logged), powerOffLine) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the init logged no line for the signal")
		}
	}
	// A run that began before the stop has written within the second.
	time.Sleep(time.Second)
	runs, err := os.ReadFile(directory + "/runs")
	if err != nil {
		t.Fatal(err)
	}
	// The second signal arrives while the init waits, as a second press of a power button sends it.
	if err := syscall.Kill(initProcessNumber, syscall.SIGUSR1); err != nil {
		t.Fatal(err)
	}
	status := initEnd(t, 30*time.Second)
	elapsed := time.Since(sent)
	laterRuns, _ := os.ReadFile(directory + "/runs")
	logged, _ := os.ReadFile(directory + "/logged")
	if !status.Signaled() || status.Signal() != syscall.SIGINT || elapsed < 5*time.Second || len(laterRuns) != len(runs) || strings.Count(string(logged), powerOffLine) != 1 {
		t.Errorf("the init ended with signal %v after %v, the periodic service ran %d times after the stop began, and the init logged %q",
			status.Signal(), elapsed, len(laterRuns)-len(runs), logged)
	}
}

func TestStopEndsWhileAnOutputStaysOpenInASocketOfTheInit(t *testing.T) {
	// A directory under a short name keeps the socket's path within the kernel's 107 bytes.
	sockets, err := os.MkdirTemp("", "s")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sockets) })
	directory := performAsPID1(t, os.Args[0], `{"services": [{"name": "leaving", "command": `+testCommandList("leave-output-in-the-passed-socket", "done")+`, "listen": ["unix:`+sockets+`/socket"]}]}`)
	if err := syscall.Kill(initProcessNumber, syscall.SIGUSR1); err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	status := initEnd(t, 4*time.Second)
	logged, err := os.ReadFile(directory + "/logged")
	// The log copier of the service never comes to the end of its output, so the init waits its one second.
	if elapsed := time.Since(began); !status.Signaled() || status.Signal() != syscall.SIGINT || elapsed < time.Second || err != nil || !strings.HasSuffix(string(logged), powerOffLine) {
		t.Errorf("the init ended with signal %v after %v, and it logged %q %v", status.Signal(), elapsed, logged, err)
	}
}
