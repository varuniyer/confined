package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The test binary becomes the subreaper under RUN_AS_SUBREAPER. Under the argument start-child it starts a child
// and becomes the subreaper, as the init does, and under print-long-line it is that child.
func TestMain(testSuite *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "print-long-line" {
		fmt.Println(strings.Repeat("0", 70000))
		fmt.Println("after")
		os.Exit(0)
	}
	if len(os.Args) > 1 && os.Args[1] == "start-child" {
		startChildAndBecomeSubreaper(os.Args[2], os.Args[3], os.Args[4], os.Args[5:])
	}
	if os.Getenv("RUN_AS_SUBREAPER") != "" {
		main()
	}
	os.Exit(testSuite.Run())
}

// startChildAndBecomeSubreaper starts the command, whose standard output is the descriptor of that number, and
// becomes the subreaper of it under the name, with the output argument. The subreaper holds no descriptor 4.
func startChildAndBecomeSubreaper(descriptor, name, output string, command []string) {
	number, err := strconv.Atoi(descriptor)
	if err == nil {
		child := exec.Command(command[0], command[1:]...)
		child.Stdout, child.Stderr = os.NewFile(uintptr(number), "output"), os.Stderr
		err = child.Start()
		if err == nil {
			if number == 4 {
				syscall.Close(number)
			}
			err = syscall.Exec(os.Args[0], []string{os.Args[0], fmt.Sprintf("child:%d:%s", child.Process.Pid, name), output}, os.Environ())
		}
	}
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

func TestSubreaperEndsWhenAChildThatEndsInitWhenExitedEnds(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	subreaperCommand := exec.Command(os.Args[0], "start-child", "1", "sleeper", "output:3:piped", "sleep", "0.2")
	subreaperCommand.Env = append(os.Environ(), "RUN_AS_SUBREAPER=1")
	subreaperCommand.ExtraFiles = []*os.File{reader}
	var logged bytes.Buffer
	subreaperCommand.Stderr = &logged
	if err := subreaperCommand.Start(); err != nil {
		t.Fatal(err)
	}
	writer.WriteString("a line\n")
	writer.Close()
	subreaperCommand.Wait()
	if status := subreaperCommand.ProcessState.ExitCode(); status != 1 {
		t.Errorf("the subreaper ended with status %d", status)
	}
	if expected := "confined: piped: a line\nconfined: sleeper: ended with status 0\n"; logged.String() != expected {
		t.Errorf("the subreaper logged %q", logged.String())
	}
}

// The child ends right after its last line, with most of its lines still in the pipe.
func TestSubreaperLogsEveryLineOfTheChildThatEnded(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	subreaperCommand := exec.Command(os.Args[0], "start-child", "4", "counter", "output:3:counter", "seq", "1", "20000")
	subreaperCommand.Env = append(os.Environ(), "RUN_AS_SUBREAPER=1")
	subreaperCommand.ExtraFiles = []*os.File{reader, writer}
	var logged bytes.Buffer
	subreaperCommand.Stderr = &logged
	if err := subreaperCommand.Start(); err != nil {
		t.Fatal(err)
	}
	writer.Close()
	subreaperCommand.Wait()
	if lines := strings.Count(logged.String(), "confined: counter: "); lines != 42 || !strings.HasSuffix(logged.String(), "confined: counter: 40\nconfined: counter: dropped 19960 lines\nconfined: counter: ended with status 0\n") {
		t.Errorf("the subreaper logged %d lines, and its last lines were %q", lines, logged.String()[max(0, logged.Len()-120):])
	}
}

// The line is longer than a pipe holds, so the child ends only when the subreaper reads all of it.
func TestSubreaperReadsALineOf70000BytesToItsEnd(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	subreaperCommand := exec.Command(os.Args[0], "start-child", "4", "writer", "output:3:writer", os.Args[0], "print-long-line")
	subreaperCommand.Env = append(os.Environ(), "RUN_AS_SUBREAPER=1")
	subreaperCommand.ExtraFiles = []*os.File{reader, writer}
	var logged bytes.Buffer
	subreaperCommand.Stderr = &logged
	if err := subreaperCommand.Start(); err != nil {
		t.Fatal(err)
	}
	writer.Close()
	timer := time.AfterFunc(10*time.Second, func() { subreaperCommand.Process.Kill() })
	subreaperCommand.Wait()
	timer.Stop()
	// The line reaches the log as 274 lines of at most 256 bytes, and 40 of the 275 lines are logged.
	if expected := "confined: writer: dropped 235 lines\nconfined: writer: ended with status 0\n"; !strings.HasSuffix(logged.String(), expected) {
		t.Errorf("the subreaper's last lines were %q in place of %q", logged.String()[max(0, logged.Len()-120):], expected)
	}
}
