package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// write builds the generator's commands and returns a generator over a new directory that holds the
// configuration, beside this package's testdata programs.
func write(t *testing.T, configuration string) (generator, string) {
	t.Setenv("GOOS", "linux")
	t.Setenv("GOARCH", "arm64")
	commands := t.TempDir()
	build := exec.Command("go", "build", "-o", commands+string(filepath.Separator), "../go-system-calls", "../allowed-system-calls")
	build.Env = append(os.Environ(), "GOARCH=")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, output)
	}
	programs, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "configuration.json")
	if err := os.WriteFile(path, []byte(configuration), 0o644); err != nil {
		t.Fatal(err)
	}
	return generator{commands, programs}, path
}

// The numbers are arm64's: sync_file_range is 84 and getppid 173.
func TestConfigurationHoldsTheSettingsOfTheRunsThatTheCommandStarts(t *testing.T) {
	g, path := write(t, `{"steps": [], "services": [{"name": "parent", "command": ["/usr/libexec/parent", "serve"],
		"generate": {"main_package_directory": "go-system-calls/testdata/two-commands", "settings": ["allowed_system_calls", "allowed_arguments"]}}]}`)
	encoded, _, err := g.configuration(path)
	if err != nil {
		t.Fatal(err)
	}
	var generated struct {
		Services []struct {
			AllowedSystemCalls []int                            `json:"allowed_system_calls"`
			AllowedArguments   map[string][]map[string][]uint64 `json:"allowed_arguments"`
		} `json:"services"`
	}
	if err := json.Unmarshal(encoded, &generated); err != nil {
		t.Fatal(err)
	}
	service := generated.Services[0]
	if slices.Contains(service.AllowedSystemCalls, 84) || !slices.Contains(service.AllowedSystemCalls, 173) {
		t.Errorf("the filter holds the call of sync or lacks the call of serve: %v", service.AllowedSystemCalls)
	}
	if flags := service.AllowedArguments["clone"]; len(flags) != 1 || len(flags[0]["flags"]) != 1 {
		t.Errorf("the configuration holds other than the one clone value of a thread: %v", service.AllowedArguments)
	}
	if strings.Contains(string(encoded), "generate") {
		t.Errorf("the configuration keeps a generate table:\n%s", encoded)
	}
}

// The numbers are arm64's: sync_file_range is 84 and getppid 173.
func TestConfigurationLeavesOutTheCallsOfANeverCalledFunction(t *testing.T) {
	g, path := write(t, `{"services": [{"name": "parent", "command": ["/usr/libexec/parent"],
		"generate": {"main_package_directory": "go-system-calls/testdata/two-commands", "settings": ["allowed_system_calls"], "never_called": ["syncCommand"]}}]}`)
	encoded, _, err := g.configuration(path)
	if err != nil {
		t.Fatal(err)
	}
	var generated struct {
		Services []struct {
			AllowedSystemCalls []int `json:"allowed_system_calls"`
		} `json:"services"`
	}
	if err := json.Unmarshal(encoded, &generated); err != nil {
		t.Fatal(err)
	}
	if allowed := generated.Services[0].AllowedSystemCalls; slices.Contains(allowed, 84) || !slices.Contains(allowed, 173) {
		t.Errorf("the filter holds the call of syncCommand or lacks the call of main: %v", allowed)
	}
}

// The numbers are arm64's: sync_file_range is 84 and getppid 173.
func TestConfigurationDerivesTheSettingsOfARunCommandStep(t *testing.T) {
	g, path := write(t, `{"steps": [{"mount": {"source": "none", "target": "/run", "type": "tmpfs"}},
		{"run_command": ["/usr/libexec/parent", "serve"], "timeout_seconds": 5,
		"generate": {"main_package_directory": "go-system-calls/testdata/two-commands", "settings": ["allowed_system_calls", "allowed_arguments"]}}], "services": []}`)
	encoded, _, err := g.configuration(path)
	if err != nil {
		t.Fatal(err)
	}
	var generated struct {
		Steps []map[string]json.RawMessage `json:"steps"`
	}
	if err := json.Unmarshal(encoded, &generated); err != nil {
		t.Fatal(err)
	}
	if len(generated.Steps) != 2 || len(generated.Steps[0]) != 1 || string(generated.Steps[1]["timeout_seconds"]) != "5" {
		t.Fatalf("the configuration changes a member that it passes on:\n%s", encoded)
	}
	var allowed []int
	if err := json.Unmarshal(generated.Steps[1]["allowed_system_calls"], &allowed); err != nil || slices.Contains(allowed, 84) || !slices.Contains(allowed, 173) {
		t.Errorf("the step's filter holds the call of sync or lacks the call of serve: %v, %v", allowed, err)
	}
	if _, kept := generated.Steps[1]["generate"]; kept || generated.Steps[1]["allowed_arguments"] == nil {
		t.Errorf("the step keeps its generate table or lacks allowed_arguments:\n%s", encoded)
	}
	g, path = write(t, `{"steps": [{"mount": {"source": "none", "target": "/run", "type": "tmpfs"},
		"generate": {"main_package_directory": "go-system-calls/testdata/two-commands", "settings": ["allowed_system_calls"]}}], "services": []}`)
	if _, _, err := g.configuration(path); err == nil || !strings.Contains(err.Error(), "step 0") || !strings.Contains(err.Error(), "run_command") {
		t.Errorf("want a refusal of the generate table of step 0, which runs no command, got %v", err)
	}
}

// The program of testdata/arguments computes a socket option's name and an advice, which the analysis cannot derive.
func TestConfigurationTakesAnUnrestrictedArgumentFromTheFileAlone(t *testing.T) {
	table := `"generate": {"main_package_directory": "go-system-calls/testdata/arguments", "settings": ["allowed_arguments"]}`
	g, path := write(t, `{"services": [{"name": "refused", "command": ["/usr/libexec/refused"], `+table+`}]}`)
	_, _, err := g.configuration(path)
	if err == nil || !strings.Contains(err.Error(), "setsockopt optname in ") || !strings.Contains(err.Error(), "madvise advice in ") || strings.Contains(err.Error(), "mmap") {
		t.Errorf("want a refusal that names the socket option and the advice and no argument of mmap, got %v", err)
	}
	g, path = write(t, `{"services": [{"name": "stated", "command": ["/usr/libexec/stated"],
		"allowed_arguments": {"setsockopt": [{"level": [1]}], "madvise": [{"advice": [4]}]}, `+table+`}]}`)
	encoded, _, err := g.configuration(path)
	if err != nil || !strings.Contains(string(encoded), `"level": [`) {
		t.Errorf("want the stated rules beside the generated ones, got %v:\n%s", err, encoded)
	}
}

func TestConfigurationRefusesWhatItCannotDerive(t *testing.T) {
	for reason, service := range map[string]string{
		"both stated and generated": `"allowed_system_calls": [1], "generate": {"main_package_directory": "go-system-calls/testdata/two-commands", "settings": ["allowed_system_calls"]}`,
		"derives no setting":        `"generate": {"main_package_directory": "go-system-calls/testdata/two-commands", "settings": ["read_paths"]}`,
		"the analysis lacks":        `"generate": {"system_call_list_file": "generate-configuration/testdata/variable-number.list", "settings": ["allowed_system_calls"]}`,
		"of clone is both":          `"allowed_arguments": {"clone": [{"flags": [1]}]}, "generate": {"main_package_directory": "go-system-calls/testdata/two-commands", "settings": ["allowed_arguments"]}`,
		"never_called stands with":  `"generate": {"system_call_list_file": "generate-configuration/testdata/variable-number.list", "settings": ["allowed_system_calls"], "never_called": ["main"]}`,
	} {
		g, path := write(t, `{"services": [{"name": "refused", "command": ["/usr/libexec/refused"], `+service+`}]}`)
		if _, _, err := g.configuration(path); err == nil || !strings.Contains(err.Error(), reason) {
			t.Errorf("want a refusal that says %q, got %v", reason, err)
		}
	}
}

func TestConfigurationWarnsOfServicesThatShareAFileButNotAConfinement(t *testing.T) {
	g, path := write(t, `{"services": [
		{"name": "reader", "command": ["/usr/libexec/shared", "read"], "read_paths": ["/etc"]},
		{"name": "twin", "command": ["/usr/libexec/shared", "read"], "read_paths": ["/etc"]},
		{"name": "writer", "command": ["/usr/libexec/shared", "write"], "write_paths": ["/var"]},
		{"name": "alone", "command": ["/usr/libexec/alone"]}]}`)
	_, warnings, err := g.configuration(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], `"reader" and "writer"`) || !strings.Contains(warnings[0], "/usr/libexec/shared") {
		t.Errorf("want one warning of reader and writer, got %q", warnings)
	}
}

func TestConfigurationReadsAFileWhoseNameEndsInTOML(t *testing.T) {
	path := filepath.Join(t.TempDir(), "configuration.toml")
	for toml, want := range map[string]string{
		"# one service\n[[services]]\nname = \"a\" # the name\ncommand = [\"/bin/a\"]\n": `{"services":[{"command":["/bin/a"],"name":"a"}]}`,
		"[[services]]\nname = \"a\"\nname = \"b\"\n":                                     path + ": line 3: name is defined twice",
	} {
		if err := os.WriteFile(path, []byte(toml), 0o644); err != nil {
			t.Fatal(err)
		}
		encoded, _, err := generator{}.configuration(path)
		var printed bytes.Buffer
		if err != nil {
			printed.WriteString(err.Error())
		} else if err := json.Compact(&printed, encoded); err != nil {
			t.Fatal(err)
		}
		if printed.String() != want {
			t.Errorf("the configuration of %q is %s", toml, printed.String())
		}
	}
}

// Printing would keep the last of two repeated keys, so the init could not see that the file holds both.
func TestConfigurationRefusesARepeatedKey(t *testing.T) {
	g, path := write(t, `{"services": [{"name": "repeated", "command": ["/usr/libexec/repeated"], "read_paths": [], "read_paths": ["/"]}]}`)
	if _, _, err := g.configuration(path); err == nil || !strings.Contains(err.Error(), `duplicate object member name "read_paths"`) {
		t.Errorf("want a refusal of the repeated key, got %v", err)
	}
}

// The clone values are the flags of a thread and of a fork that os/exec makes. One mask of both would admit
// each bit by itself.
func TestArgumentRulesHoldEachDerivedValueAndFailOnAnUnrestrictedOne(t *testing.T) {
	list := `argument clone flags=331520
argument clone flags=20736
argument madvise advice=4
argument madvise advice=8
argument mmap flags=2
argument mmap flags=32
argument mmap prot=1
argument prctl option=15
argument setsockopt level=1 optname=2
argument setsockopt level=1 optname=6
argument setsockopt level=6 optname=1
argument setsockopt level=6
argument fcntl cmd=1
unrestricted setsockopt optname in example.f: a value
unrestricted mmap prot in runtime.mmap: UnOp t29 in runtime.vgetrandomGetState at vgetrandom_linux.go:54
unrestricted fcntl cmd in example.h: a value
`
	merged, err := mergeArguments(json.RawMessage(`{"fcntl": [{"cmd": ["F_GETFD"]}], "setsockopt": [{"level": [1], "optname": [2, 6]}]}`), list)
	expected := `{"clone":[{"flags":[20736,331520]}],"fcntl":[{"cmd":["F_GETFD"]}],"madvise":[{"advice":[4,8]}],"mmap":[{"flags":[34]}],"prctl":[{"option":[15]}],"setsockopt":[{"level":[1],"optname":[2,6]}]}`
	if err != nil || string(merged) != expected {
		t.Errorf("got %s, %v", merged, err)
	}
	_, err = mergeArguments(json.RawMessage(`{"fcntl": [{"cmd": ["F_GETFD"]}]}`), list)
	if err == nil || !strings.Contains(err.Error(), "setsockopt optname in example.f") || strings.Contains(err.Error(), "mmap") || strings.Contains(err.Error(), "fcntl") {
		t.Errorf("want a refusal that names the socket option alone, got %v", err)
	}
	_, err = mergeArguments(nil, "argument mmap prot=1\nunrestricted mmap prot in example.g: a value\n")
	if err == nil || !strings.Contains(err.Error(), "mmap prot in example.g") {
		t.Errorf("want a refusal of the protection that the program computes, got %v", err)
	}
}
