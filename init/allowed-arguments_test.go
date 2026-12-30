package main

import (
	jsonv2 "encoding/json/v2"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

func parsedArguments(t *testing.T, encoded string) *argumentRules {
	var rules argumentRules
	if err := jsonv2.Unmarshal([]byte(encoded), &rules); err != nil {
		t.Fatal(err)
	}
	if err := rules.refusal(); err != nil {
		t.Fatal(err)
	}
	return &rules
}

func TestArgumentRules(t *testing.T) {
	const allowed, notPermitted, notImplemented = 0x7fff0000, 0x00050001, 0x00050026
	// 300 values pass the 255 instructions that a conditional jump spans.
	long := make([]string, 300)
	for index := range long {
		long[index] = strconv.Itoa(1000 + index)
	}
	rules := parsedArguments(t, `{"prctl": [{"option": ["PR_SET_NAME", `+strings.Join(long, ",")+`]}],
		"setsockopt": [{"level": ["SOL_SOCKET"], "optname": ["SO_REUSEADDR", "SO_BROADCAST"]}, {"level": ["IPPROTO_TCP"]}],
		"mmap": [{"prot": ["PROT_READ", "PROT_WRITE"], "flags": ["MAP_PRIVATE", "MAP_ANONYMOUS"]}],
		"clone": [{"flags": [331520, "SIGCHLD"]}]}`)
	for _, architecture := range []string{"arm64", "amd64"} {
		callNumbers := systemCallNumbers[architecture]
		number := func(call string) uint32 { return allowedArguments[call].numbers[callNumbers.architecture] }
		list := []int{}
		for call := range allowedArguments {
			list = append(list, int(number(call)))
		}
		for _, listed := range []*[]int{&list, nil} {
			filter := systemCallFilter(listed, nil, rules, callNumbers, 0, listed != nil, false, false)
			for index, call := range []struct {
				number    uint32
				arguments []uint64
				expected  uint32
			}{
				{number("prctl"), []uint64{syscall.PR_SET_NAME}, allowed},
				{number("prctl"), []uint64{1299}, allowed},
				{number("prctl"), []uint64{0xffffffff00000000 | 1150}, allowed},
				{number("prctl"), []uint64{syscall.PR_SET_DUMPABLE}, notPermitted},
				{number("setsockopt"), []uint64{3, 1, 2}, allowed},
				{number("setsockopt"), []uint64{3, 1, 6}, allowed},
				{number("setsockopt"), []uint64{3, 1, 7}, notPermitted},
				{number("setsockopt"), []uint64{3, 6, 99}, allowed},
				{number("setsockopt"), []uint64{3, 41, 2}, notPermitted},
				{number("getsockopt"), []uint64{3, 41, 2}, allowed},
				{number("mmap"), []uint64{0, 1, 3, 0x22}, allowed},
				{number("mmap"), []uint64{0, 1, 0, 0x22}, allowed},
				// The rule leaves MAP_FIXED (0x10) out, and the filter passes it for the launch image's mappings alone.
				{number("mmap"), []uint64{0, 1, 3, 0x32}, allowed},
				{number("mmap"), []uint64{0, 1, 1, 0x32}, notPermitted},
				{number("mmap"), []uint64{0, 1, 3, 0x12}, notPermitted},
				{number("mmap"), []uint64{0, 1, 7, 0x22}, notPermitted},
				// 331520 holds the flags of a thread, CLONE_VM (0x100) among them, and 17 is SIGCHLD. A word of
				// bits from two listed values, or of some bits of one, equals neither.
				{number("clone"), []uint64{0x50f00}, allowed},
				{number("clone"), []uint64{17}, allowed},
				{number("clone"), []uint64{0x100 | 17}, notPermitted},
				{number("clone"), []uint64{0x100}, notPermitted},
				{number("clone"), []uint64{0x200}, notPermitted},
				{callNumbers.clone3, nil, notImplemented},
				{425, nil, notPermitted},
			} {
				if result := filterResult(t, filter, callNumbers.architecture, call.number, call.arguments...); result != call.expected {
					t.Errorf("%s, list %v, call %d: %#x in place of %#x", architecture, listed != nil, index, result, call.expected)
				}
			}
		}
	}
}

func TestLaunchedProcessMakesCallsWithTheListedArgumentsAlone(t *testing.T) {
	// PR_GET_DUMPABLE is 3 and PR_GET_NAME 16, and F_GETFD is 1 and F_GETFL 3. PR_GET_NAME fails with EFAULT on
	// the address 0, which shows that the kernel took the call.
	calls := []string{"system-calls",
		fmt.Sprintf("%d,3", syscall.SYS_PRCTL), fmt.Sprintf("%d,16", syscall.SYS_PRCTL),
		fmt.Sprintf("%d,1,1", syscall.SYS_FCNTL), fmt.Sprintf("%d,1,3", syscall.SYS_FCNTL)}
	list := `"allowed_arguments": {"prctl": [{"option": ["PR_GET_DUMPABLE"]}], "fcntl": [{"cmd": ["F_GETFD"]}]}`
	// The launch image's own calls precede the filter or pass it: a change of user takes prctl calls.
	settings := []string{`{` + list + `}`, `{` + list + `, "allowed_system_calls": [` + everySystemCall + `]}`,
		`{` + list + `, "disabled_defaults": ["system_call_filter"]}`}
	if os.Getuid() == 0 {
		settings = append(settings, `{`+list+`, "user_number": 1001, "group_number": 1001}`, `{`+list+`, "capabilities": ["CAP_SYS_ADMIN"]}`)
	}
	for _, setting := range settings {
		if output, err := launchedOutput(t, setting, "test-command", calls...); err != nil || output != "0\n1\n0\n1\n" {
			t.Errorf("%s under %.90s the process printed %q %v", runtime.GOARCH, setting, output, err)
		}
	}
}

func TestRefusedArgumentRules(t *testing.T) {
	for rules, expected := range map[string]string{
		`{"read": [{"fd": [0]}]}`:               `"read" takes any argument`,
		`{"prctl": []}`:                         "one rule or more",
		`{"prctl": [{}]}`:                       "is empty",
		`{"prctl": [{"cmd": [1]}]}`:             `"cmd" is another`,
		`{"prctl": [{"option": []}]}`:           "one value or more",
		`{"prctl": [{"option": ["SO_ERROR"]}]}`: "unknown value",
		`{"prctl": [{"option": [4294967296]}]}`: "32 bits",
		`{"prctl": [{"option": [-1]}]}`:         "32 bits",
		// A number and a name state the values of one accepted rule.
		`{"prctl": [{"option": [1, "PR_SET_VMA"]}]}`: "",
	} {
		var settings configuration
		content := `{"services": [{"name": "a", "command": ["/bin/true"], "allowed_arguments": ` + rules + `}]}`
		err := jsonv2.Unmarshal([]byte(content), &settings)
		if err == nil {
			err = settings.refusal()
		}
		if expected == "" && err != nil || expected != "" && (err == nil || !strings.Contains(err.Error(), expected)) {
			t.Errorf("%s gave %v in place of %q", rules, err, expected)
		}
	}
	var settings configuration
	err := jsonv2.Unmarshal([]byte(`{"drop_privileges": {"user_number": 1, "group_number": 1, "allowed_arguments": {}}}`), &settings)
	if err == nil {
		err = settings.refusal()
	}
	if err == nil || !strings.Contains(err.Error(), "allowed_arguments") {
		t.Errorf("drop_privileges with allowed_arguments gave %v", err)
	}
}

// numbers.go and arguments.go of the generator hold a second copy of the allowed calls.
func TestAllowedArgumentsMatchTheGeneratorsTables(t *testing.T) {
	for architecture, callNumbers := range systemCallNumbers {
		for name, allowed := range allowedArguments {
			if number, known := generatorNumbers(t, architecture)[name]; !known || number != int(allowed.numbers[callNumbers.architecture]) {
				t.Errorf("%s: %s has the number %d, and the generator's table holds %d", architecture, name, allowed.numbers[callNumbers.architecture], number)
			}
		}
	}
	content, err := os.ReadFile("../generator/go-system-calls/arguments.go")
	if err != nil {
		t.Fatal(err)
	}
	_, table, _ := strings.Cut(string(content), "var allowedArguments = map[string][][]argument{\n")
	table, _, _ = strings.Cut(table, "\n}")
	generated := map[string]map[string]uint32{}
	for _, line := range strings.Split(table, "\n") {
		call := regexp.MustCompile(`^\t"(\w+)":`).FindStringSubmatch(line)
		if call == nil {
			continue
		}
		generated[call[1]] = map[string]uint32{}
		for _, match := range regexp.MustCompile(`\{"(\w+)", (\d)\}`).FindAllStringSubmatch(line, -1) {
			index, _ := strconv.Atoi(match[2])
			generated[call[1]][match[1]] = uint32(index)
		}
	}
	// generate-configuration names the arguments that are bit masks, and the call whose flags it leaves out.
	source, err := os.ReadFile("../generator/generate-configuration/arguments.go")
	if err != nil {
		t.Fatal(err)
	}
	masks := regexp.MustCompile(`slices\.Contains\(\[\]string\{(.*)\}, name\)(?: && call != "(\w+)")?`).FindStringSubmatch(string(source))
	if masks == nil {
		t.Fatal("generate-configuration's list of mask arguments is absent")
	}
	for name, allowed := range allowedArguments {
		for argument, value := range allowed.arguments {
			if value.mask != (strings.Contains(masks[1], strconv.Quote(argument)) && name != masks[2]) {
				t.Errorf("%s: the init and the generator disagree whether %s is a mask", name, argument)
			}
		}
	}
	held := map[string]map[string]uint32{}
	for name, allowed := range allowedArguments {
		held[name] = map[string]uint32{}
		for argument, value := range allowed.arguments {
			held[name][argument] = value.index
		}
	}
	if !reflect.DeepEqual(held, generated) {
		t.Errorf("the init checks the arguments %v, and the generator derives %v", held, generated)
	}
}
