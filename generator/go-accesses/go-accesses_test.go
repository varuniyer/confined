package main

import (
	"strings"
	"testing"
)

func TestAnalyzeStatesTheAccessesOfAProgramWithConstantPaths(t *testing.T) {
	t.Setenv("GOOS", "linux")
	t.Setenv("GOARCH", "arm64")
	rules, unresolved, err := analyze("./testdata/device")
	if err != nil || len(unresolved) > 0 {
		t.Fatal(err, unresolved)
	}
	for _, rule := range []string{
		"(allow device_t dev_example_t (chr_file (read write open getattr ioctl)))",
		"(allowx device_t dev_example_t (ioctl chr_file (0x5401)))",
		`"read_paths":["/dev/example"]`,
		`"connect_tcp_ports":[]`,
	} {
		if !strings.Contains(rules, rule) {
			t.Errorf("the rules lack %s:\n%s", rule, rules)
		}
	}
	if strings.Contains(rules, "/etc/debug") || strings.Contains(rules, "capability") {
		t.Errorf("the rules allow an access outside the program's own calls:\n%s", rules)
	}
}

func TestAnalyzeRefusesAPathThatTheProgramComputes(t *testing.T) {
	t.Setenv("GOOS", "linux")
	t.Setenv("GOARCH", "arm64")
	rules, unresolved, err := analyze("./testdata/computed-path")
	if err != nil || rules != "" || len(unresolved) == 0 {
		t.Fatalf("the analysis gave the rules %q, the unresolved accesses %v, and the error %v", rules, unresolved, err)
	}
}

func TestAnalyzeFindsEveryPathStoredInACapturedVariable(t *testing.T) {
	t.Setenv("GOOS", "linux")
	t.Setenv("GOARCH", "arm64")
	rules, unresolved, err := analyze("./testdata/captured-path")
	if err != nil || len(unresolved) > 0 {
		t.Fatal(err, unresolved)
	}
	if !strings.Contains(rules, `"read_paths":["/etc/first","/etc/second"]`) {
		t.Errorf("the rules lack a path that the program opens:\n%s", rules)
	}
}
