package main

import (
	"slices"
	"strings"
	"testing"
)

func TestAnalyzeStatesTheAccessesOfAProgramWithConstantPaths(t *testing.T) {
	t.Setenv("GOOS", "linux")
	t.Setenv("GOARCH", "arm64")
	rules, _, unresolved, err := analyze("./testdata/device")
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
	rules, _, unresolved, err := analyze("./testdata/computed-path")
	if err != nil || rules != "" || len(unresolved) == 0 {
		t.Fatalf("the analysis gave the rules %q, the unresolved accesses %v, and the error %v", rules, unresolved, err)
	}
}

func TestAnalyzeFindsEveryPathStoredInACapturedVariable(t *testing.T) {
	t.Setenv("GOOS", "linux")
	t.Setenv("GOARCH", "arm64")
	rules, _, unresolved, err := analyze("./testdata/captured-path")
	if err != nil || len(unresolved) > 0 {
		t.Fatal(err, unresolved)
	}
	if !strings.Contains(rules, `"read_paths":["/etc/first","/etc/second"]`) {
		t.Errorf("the rules lack a path that the program opens:\n%s", rules)
	}
}

func TestAnalyzeRefusesEverySystemCallWithoutAClassification(t *testing.T) {
	t.Setenv("GOOS", "linux")
	t.Setenv("GOARCH", "arm64")
	rules, _, unresolved, err := analyze("./testdata/unclassified")
	if err != nil || rules != "" {
		t.Fatalf("the analysis gave the rules %q and the error %v", rules, err)
	}
	for _, access := range []string{
		"system call SYS_RENAMEAT in ",
		"system call SYS_SOCKET in ",
		"system call with a computed number in ",
		"syscall.Syscall held as a value in ",
		"function without Go source golang.org/x/sys/unix.syscall_prlimit",
	} {
		if !slices.ContainsFunc(unresolved, func(found string) bool { return strings.HasPrefix(found, access) }) {
			t.Errorf("the unresolved accesses lack %q: %v", access, unresolved)
		}
	}
}

func TestExplanationNamesTheCallsThatPassedEachPath(t *testing.T) {
	t.Setenv("GOOS", "linux")
	t.Setenv("GOARCH", "arm64")
	_, explanation, unresolved, err := analyze("./testdata/shared-helper")
	if err != nil || len(unresolved) > 0 {
		t.Fatal(err, unresolved)
	}
	const command = "confined/generator/go-accesses/testdata/shared-helper."
	for path, caller := range map[string]string{"/etc/first": "first", "/etc/second": "second"} {
		want := "read " + path + "\n\t" + command + "main > " + command + caller + " > " + command + "open > syscall.Open > "
		if !strings.Contains(explanation, want) {
			t.Errorf("the explanation lacks %q:\n%s", want, explanation)
		}
	}
}

func TestAnalyzeLeavesOutTheNewFunctionOfAPoolThatNothingTakesFrom(t *testing.T) {
	t.Setenv("GOOS", "linux")
	t.Setenv("GOARCH", "arm64")
	rules, _, unresolved, err := analyze("./testdata/pools")
	if err != nil || len(unresolved) > 0 {
		t.Fatal(err, unresolved)
	}
	if !strings.Contains(rules, `"read_paths":["/etc/named","/etc/pointed"]`) {
		t.Errorf("the rules hold other paths than the two that the program opens:\n%s", rules)
	}
}
