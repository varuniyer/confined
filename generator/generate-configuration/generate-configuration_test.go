package main

import (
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
		t.Errorf("the configuration holds other than one clone mask: %v", service.AllowedArguments)
	}
	if strings.Contains(string(encoded), "generate") {
		t.Errorf("the configuration keeps a generate table:\n%s", encoded)
	}
}

func TestConfigurationRefusesWhatItCannotDerive(t *testing.T) {
	for reason, service := range map[string]string{
		"both stated and generated": `"allowed_system_calls": [1], "generate": {"main_package_directory": "go-system-calls/testdata/two-commands", "settings": ["allowed_system_calls"]}`,
		"derives no setting":        `"generate": {"main_package_directory": "go-system-calls/testdata/two-commands", "settings": ["read_paths"]}`,
		"the analysis lacks":        `"generate": {"system_call_list_file": "generate-configuration/testdata/variable-number.list", "settings": ["allowed_system_calls"]}`,
		"of clone is both":          `"allowed_arguments": {"clone": [{"flags": [1]}]}, "generate": {"main_package_directory": "go-system-calls/testdata/two-commands", "settings": ["allowed_arguments"]}`,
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

// Printing would keep the last of two repeated keys, so the init could not see that the file holds both.
func TestConfigurationRefusesARepeatedKey(t *testing.T) {
	g, path := write(t, `{"services": [{"name": "repeated", "command": ["/usr/libexec/repeated"], "read_paths": [], "read_paths": ["/"]}]}`)
	if _, _, err := g.configuration(path); err == nil || !strings.Contains(err.Error(), `duplicate object member name "read_paths"`) {
		t.Errorf("want a refusal of the repeated key, got %v", err)
	}
}

func TestArgumentRulesLeaveOutUnrestrictedArguments(t *testing.T) {
	list := `argument madvise advice=4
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
unrestricted mmap prot in example.g: a value
unrestricted fcntl cmd in example.h: a value
`
	merged, warnings, err := mergeArguments(json.RawMessage(`{"fcntl": [{"cmd": ["F_GETFD"]}]}`), list)
	expected := `{"fcntl":[{"cmd":["F_GETFD"]}],"madvise":[{"advice":[4,8]}],"mmap":[{"flags":[34]}],"prctl":[{"option":[15]}],"setsockopt":[{"level":[1],"optname":[2,6]},{"level":[6]}]}`
	if err != nil || string(merged) != expected || len(warnings) != 2 {
		t.Errorf("got %s, %q, %v", merged, warnings, err)
	}
}
