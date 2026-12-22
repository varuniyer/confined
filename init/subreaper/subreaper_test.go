package main

import (
	"bytes"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// The test binary becomes the subreaper when the test's shell runs it with RUN_AS_SUBREAPER.
func TestMain(testSuite *testing.M) {
	if os.Getenv("RUN_AS_SUBREAPER") != "" {
		main()
	}
	os.Exit(testSuite.Run())
}

// The shell starts a child and then becomes the subreaper, as the init does.
func TestSubreaperEndsWhenAChildThatEndsInitWhenExitedEnds(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	shellCommand := exec.Command("sh", "-c", `sleep 0.2 & exec "$0" "child:$!:sleeper" output:3:piped`, os.Args[0])
	shellCommand.Env = append(os.Environ(), "RUN_AS_SUBREAPER=1")
	shellCommand.ExtraFiles = []*os.File{reader}
	var logged bytes.Buffer
	shellCommand.Stderr = &logged
	if err := shellCommand.Start(); err != nil {
		t.Fatal(err)
	}
	writer.WriteString("a line\n")
	writer.Close()
	shellCommand.Wait()
	if status := shellCommand.ProcessState.ExitCode(); status != 1 {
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
	shellCommand := exec.Command("sh", "-c", `seq 1 20000 >&4 & exec "$0" "child:$!:counter" output:3:counter 4>&-`, os.Args[0])
	shellCommand.Env = append(os.Environ(), "RUN_AS_SUBREAPER=1")
	shellCommand.ExtraFiles = []*os.File{reader, writer}
	var logged bytes.Buffer
	shellCommand.Stderr = &logged
	if err := shellCommand.Start(); err != nil {
		t.Fatal(err)
	}
	writer.Close()
	shellCommand.Wait()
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
	shellCommand := exec.Command("sh", "-c", `sh -c 'printf "%070000d\n" 0; echo after' >&4 & exec "$0" "child:$!:writer" output:3:writer 4>&-`, os.Args[0])
	shellCommand.Env = append(os.Environ(), "RUN_AS_SUBREAPER=1")
	shellCommand.ExtraFiles = []*os.File{reader, writer}
	var logged bytes.Buffer
	shellCommand.Stderr = &logged
	if err := shellCommand.Start(); err != nil {
		t.Fatal(err)
	}
	writer.Close()
	timer := time.AfterFunc(10*time.Second, func() { shellCommand.Process.Kill() })
	shellCommand.Wait()
	timer.Stop()
	// The line reaches the log as 274 lines of at most 256 bytes, and 40 of the 275 lines are logged.
	if expected := "confined: writer: dropped 235 lines\nconfined: writer: ended with status 0\n"; !strings.HasSuffix(logged.String(), expected) {
		t.Errorf("the subreaper's last lines were %q in place of %q", logged.String()[max(0, logged.Len()-120):], expected)
	}
}
