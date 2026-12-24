package main

import (
	"os"
	"os/exec"
	"testing"
)

// runBuild runs the configuration in the run mode, in a cgroup of its own, and returns the output.
func runBuild(t *testing.T, configuration string) (string, error) {
	if os.Getuid() != 0 {
		t.Skip("cgroups take user 0")
	}
	file := t.TempDir() + "/confined.json"
	if err := os.WriteFile(file, []byte(configuration), 0o644); err != nil {
		t.Fatal(err)
	}
	cgroup := "/sys/fs/cgroup/confined-test-run"
	if err := os.MkdirAll(cgroup, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		os.Remove(cgroup + "/init")
		removeCgroup(cgroup)
	})
	output, err := exec.Command(os.Args[0], "run", file, cgroup).CombinedOutput()
	return string(output), err
}

func TestRunEndsAProcessThatAServiceLeftRunning(t *testing.T) {
	left := t.TempDir() + "/left"
	output, err := runBuild(t, `{"services": [{"name": "leaves", "command": `+testCommandList("leave-sleep")+`, "wait": true},
		{"name": "after", "command": ["/bin/touch", "`+left+`"], "wait": true}]}`)
	if _, statErr := os.Stat(left); err != nil || statErr != nil {
		t.Errorf("run gave %v %v and logged %q", err, statErr, output)
	}
}
