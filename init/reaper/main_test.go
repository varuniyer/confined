package main

import (
	"bytes"
	"os"
	"os/exec"
	"testing"
)

// The test binary becomes the reaper when the test's shell runs it with RUN_AS_REAPER.
func TestMain(m *testing.M) {
	if os.Getenv("RUN_AS_REAPER") != "" {
		main()
	}
	os.Exit(m.Run())
}

// The shell starts a child and then becomes the reaper, as the init does.
func TestReaperEndsWhenAChildThatMustKeepRunningEnds(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	shell := exec.Command("sh", "-c", `sleep 0.2 & exec "$0" "child:$!:sleeper" output:3:piped`, os.Args[0])
	shell.Env = append(os.Environ(), "RUN_AS_REAPER=1")
	shell.ExtraFiles = []*os.File{reader}
	var logged bytes.Buffer
	shell.Stderr = &logged
	if err := shell.Start(); err != nil {
		t.Fatal(err)
	}
	writer.WriteString("a line\n")
	writer.Close()
	shell.Wait()
	if status := shell.ProcessState.ExitCode(); status != 1 {
		t.Errorf("the reaper ended with status %d", status)
	}
	if expected := "confined: piped: a line\nconfined: sleeper: ended with status 0\n"; logged.String() != expected {
		t.Errorf("the reaper logged %q", logged.String())
	}
}
