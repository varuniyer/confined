package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// What executableMemory returns under PR_SET_MDWE and without it, and the flags that PR_GET_MDWE gives.
const (
	refusedByMDWE = "a writable and executable mapping: permission denied\nexecute permission on a writable mapping: permission denied\nan executable mapping of a written memory file: <nil>\n"
	everyMapping  = "a writable and executable mapping: <nil>\nexecute permission on a writable mapping: <nil>\nan executable mapping of a written memory file: <nil>\n"

	withoutBlock = `"disabled_defaults": ["executable_mapping_block"]`
	optedOut     = `"disabled_defaults": ["executable_mapping_block", "writable_executable_memory_block"]`
)

func mdweFlags() string {
	flags, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL, prGetMDWE, 0, 0, 0, 0, 0)
	return fmt.Sprintf("flags %d %d", flags, errno)
}

func expectFiles(t *testing.T, directory string, expected map[string]string) {
	t.Helper()
	for file, want := range expected {
		if content, err := os.ReadFile(directory + "/" + file); err != nil || string(content) != want {
			t.Errorf("%s holds %q %v, want %q", file, content, err, want)
		}
	}
}

func TestLaunchSetsTheFlagUnlessDisabled(t *testing.T) {
	if answers := executableMemory(); answers != everyMapping {
		t.Skipf("without the init, the kernel answered\n%s", answers)
	}
	directory := t.TempDir()
	memory := []string{os.Args[0], "test-command", "memory", directory + "/memory"}
	for _, launch := range []struct{ parent, settings, want, failure string }{
		{"", `{` + withoutBlock + `}`, "flags 1 0\n" + refusedByMDWE, ""},
		{"", `{` + optedOut + `}`, "flags 0 0\n" + everyMapping, ""},
		{"under-inherited-flag", `{` + withoutBlock + `}`, "flags 1 0\n" + refusedByMDWE, ""},
		{"under-inherited-flag", `{` + optedOut + `}`, "", "an outer parent set PR_SET_MDWE"},
		{"refusing-the-flag", `{` + withoutBlock + `}`, "", "PR_SET_MDWE: invalid argument"},
	} {
		os.Remove(directory + "/memory")
		arguments := append([]string{os.Args[0], "launch", launch.settings}, memory...)
		if launch.parent != "" {
			arguments = append([]string{os.Args[0], "test-command", launch.parent}, arguments...)
		}
		output, err := exec.Command(arguments[0], arguments[1:]...).CombinedOutput()
		content, _ := os.ReadFile(directory + "/memory")
		if string(content) != launch.want || (err == nil) != (launch.failure == "") || !strings.Contains(string(output), launch.failure) {
			t.Errorf("%s with %s: %v %q, and the command wrote %q", launch.parent, launch.settings, err, output, content)
		}
	}
}

func TestInitKeepsItsFlagToItself(t *testing.T) {
	if answers := executableMemory(); answers != everyMapping {
		t.Skipf("without the init, the kernel answered\n%s", answers)
	}
	directory := performAsPID1(t, os.Args[0], `{"steps": [
		{"run_command": ["/bin/touch", "report-own-memory"]}, {"execute_again": true},
		{"run_command": `+testCommandList("memory", "step")+`, `+withoutBlock+`},
		{"run_command": `+testCommandList("memory", "opted-out-step")+`, `+optedOut+`}], "services": [
		{"name": "service", "wait": true, `+withoutBlock+`, "command": `+testCommandList("memory", "service")+`},
		{"name": "opted-out", "wait": true, `+optedOut+`, "command": `+testCommandList("memory", "opted-out-service")+`},
		{"name": "last", "wait": true, "command": ["/bin/touch", "done"]}]}`)
	expectFiles(t, directory, map[string]string{
		"own-memory": "flags 3 0\n" + refusedByMDWE,
		"step":       "flags 1 0\n" + refusedByMDWE, "opted-out-step": "flags 0 0\n" + everyMapping,
		"service": "flags 1 0\n" + refusedByMDWE, "opted-out-service": "flags 0 0\n" + everyMapping,
	})
}

func TestRunKeepsItsFlagToItself(t *testing.T) {
	if answers := executableMemory(); answers != everyMapping {
		t.Skipf("without the init, the kernel answered\n%s", answers)
	}
	directory := t.TempDir()
	t.Setenv("CONFINED_TEST_OWN_MEMORY", directory+"/own-memory")
	output, err := runBuild(t, `{"services": [
		{"name": "service", "wait": true, `+withoutBlock+`, "command": `+testCommandList("memory", directory+"/service")+`},
		{"name": "opted-out", "wait": true, `+optedOut+`, "command": `+testCommandList("memory", directory+"/opted-out")+`},
		{"name": "sleep", "wait": true, "command": ["/bin/sleep", "1"]}]}`)
	if err != nil {
		t.Fatalf("run gave %v and logged %q", err, output)
	}
	expectFiles(t, directory, map[string]string{"own-memory": "flags 3 0\n" + refusedByMDWE,
		"service": "flags 1 0\n" + refusedByMDWE, "opted-out": "flags 0 0\n" + everyMapping})
}

// An outer parent's flag holds the init too, which goes on and fails the start of a service that disables the block.
func TestInitUnderAnInheritedFlagFailsAnOptedOutService(t *testing.T) {
	if os.Getenv("CONFINED_TEST_INHERITED") == "" {
		command := exec.Command(os.Args[0], "test-command", "under-inherited-flag", os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
		command.Env = append(os.Environ(), "CONFINED_TEST_INHERITED=1")
		if output, err := command.CombinedOutput(); err != nil {
			t.Errorf("%v %s", err, output)
		} else if strings.Contains(string(output), "--- SKIP") {
			t.Skip("the test under the flag skipped")
		}
		return
	}
	directory := performAsPID1(t, os.Args[0], `{"services": [
		{"name": "opted-out", `+optedOut+`, "command": `+testCommandList("memory", "opted-out")+`},
		{"name": "service", "wait": true, `+withoutBlock+`, "command": `+testCommandList("memory", "service")+`},
		{"name": "last", "wait": true, "command": ["/bin/touch", "done"]}]}`)
	expectFiles(t, directory, map[string]string{"service": "flags 1 0\n" + refusedByMDWE})
	logged, err := os.ReadFile(directory + "/logged")
	if _, ran := os.Stat(directory + "/opted-out"); err != nil || ran == nil || !strings.Contains(string(logged), "opted-out: the first start failed: launch: an outer parent set PR_SET_MDWE") {
		t.Errorf("the init logged %q %v, and the command's file: %v", logged, err, ran)
	}
}

// The program that switch_root executes writes its report to the init's log, because it lies outside the test's root.
func TestTheNewInitOfSwitchRootHoldsTheFlag(t *testing.T) {
	if answers := executableMemory(); answers != everyMapping {
		t.Skipf("without the init, the kernel answered\n%s", answers)
	}
	whileRunning = func(directory string) {
		if logged, _ := os.ReadFile(directory + "/logged"); strings.HasSuffix(string(logged), "end of the report\n") {
			os.WriteFile(directory+"/done", nil, 0o644)
		}
	}
	t.Cleanup(func() { whileRunning = nil })
	root := t.TempDir()
	directory := performAsPID1(t, os.Args[0], `{"steps": [
		{"mount": {"source": "tmpfs", "target": "`+root+`", "filesystem": "tmpfs"}},
		{"run_command": `+testCommandList("make-new-root", root)+`},
		{"mount": {"source": "tmpfs", "target": "/sys", "filesystem": "tmpfs"}},
		{"mount": {"source": "tmpfs", "target": "/run", "filesystem": "tmpfs"}},
		{"switch_root": {"target": "`+root+`", "new_init": "/confined-test-new-init"}}]}`)
	logged, err := os.ReadFile(directory + "/logged")
	if err != nil || !strings.Contains(string(logged), "new init:\nflags 1 0\n"+refusedByMDWE) {
		t.Errorf("the new init reported %q %v", logged, err)
	}
}

func TestSubreaperAndHelperHoldTheFlag(t *testing.T) {
	own, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	commands := t.TempDir()
	for _, command := range []string{"init", "subreaper", "connection-limiter"} {
		if err := os.WriteFile(commands+"/"+command, own, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, reached := range []string{commands, filepath.Dir(commands)} {
		if err := os.Chmod(reached, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	whileRunning = func(directory string) {
		logged, _ := os.ReadFile(directory + "/logged")
		if strings.Contains(string(logged), "in the subreaper's place") && strings.Contains(string(logged), "in the helper's place") {
			os.WriteFile(directory+"/done", nil, 0o644)
		}
	}
	t.Cleanup(func() { whileRunning = nil })
	directory := performAsPID1(t, commands+"/init", `{"services": [{"name": "first", "command": ["/bin/sleep", "60"], "limited_listen": [{"address": "127.0.0.1:48212",
		"sources": ["127.0.0.0/8"], "connections_per_minute": 1, "open_connections": 1, "block_seconds": 1, "user_number": 2001, "group_number": 2001, "allowed_system_calls": [`+everySystemCall+`]}]}],
		"drop_privileges": {"user_number": 990, "group_number": 990}}`)
	logged, err := os.ReadFile(directory + "/logged")
	for _, line := range []string{"in the subreaper's place, flags 1 0\n", "in the helper's place, flags 1 0\n"} {
		if err != nil || !strings.Contains(string(logged), line) {
			t.Errorf("the log %q %v lacks %q", logged, err, line)
		}
	}
}

// A service with an image_root takes the flag from a launch image that is PID 1 of its own namespace.
func TestAServiceInAnImagesRootTakesTheFlagUnlessDisabled(t *testing.T) {
	if answers := executableMemory(); answers != everyMapping {
		t.Skipf("without the init, the kernel answered\n%s", answers)
	}
	image := t.TempDir()
	own, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(image+"/confined-test-new-init", own, 0o755); err != nil {
		t.Fatal(err)
	}
	service := `"wait": true, "command": ["/confined-test-new-init"], "image_root": {"directory": "` + image + `"}`
	directory := performAsPID1(t, os.Args[0], `{"services": [{"name": "blocked", `+service+`, `+withoutBlock+`},
		{"name": "opted-out", `+service+`, `+optedOut+`}, {"name": "last", "wait": true, "command": ["/bin/touch", "done"]}]}`)
	logged, err := os.ReadFile(directory + "/logged")
	for name, want := range map[string]string{"blocked": "flags 1 0\n" + refusedByMDWE, "opted-out": "flags 0 0\n" + everyMapping} {
		lines := ""
		for _, line := range strings.SplitAfter(string(logged), "\n") {
			if rest, found := strings.CutPrefix(line, "confined: "+name+": "); found {
				lines += rest
			}
		}
		if err != nil || !strings.Contains(lines, want) {
			t.Errorf("%s logged %q %v, want %q", name, lines, err, want)
		}
	}
}
