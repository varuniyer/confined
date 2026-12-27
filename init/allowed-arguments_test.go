package main

import (
	jsonv2 "encoding/json/v2"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

func TestFilterRulesRefuseUnlistedArguments(t *testing.T) {
	const allowed, notPermitted = 0x7fff0000, 0x00050001
	var rules argumentRules
	if err := jsonv2.Unmarshal([]byte(`{"prctl": [{"option": ["PR_SET_NAME"]}], "mmap": [{"prot": ["PROT_READ"], "flags": ["MAP_PRIVATE"]}]}`), &rules); err != nil {
		t.Fatal(err)
	}
	if err := rules.refusal(); err != nil {
		t.Fatal(err)
	}
	for architecture, callNumbers := range systemCallNumbers {
		prctl, mmap := allowedArguments["prctl"].numbers[callNumbers.architecture], allowedArguments["mmap"].numbers[callNumbers.architecture]
		for index, call := range []struct {
			number    uint32
			arguments []uint64
			expected  uint32
		}{
			{prctl, []uint64{syscall.PR_SET_NAME}, allowed},
			{prctl, []uint64{syscall.PR_SET_DUMPABLE}, notPermitted},
			{mmap, []uint64{0, 1, 1, 2}, allowed},
			{mmap, []uint64{0, 1, 3, 2}, notPermitted},
			{callNumbers.ioctl, nil, allowed},
		} {
			if result := filterResult(t, append(append(filterPrologue(callNumbers), rules.filterRules(callNumbers.architecture)...), allow), callNumbers.architecture, call.number, call.arguments...); result != call.expected {
				t.Errorf("%s, call %d: %#x in place of %#x", architecture, index, result, call.expected)
			}
		}
	}
}

func TestArgumentRulesRefusal(t *testing.T) {
	for encoded, expected := range map[string]string{`{"read": [{"fd": [0]}]}`: `"read" takes any argument`, `{"prctl": [{"option": ["SO_ERROR"]}]}`: "unknown value"} {
		var rules argumentRules
		if err := jsonv2.Unmarshal([]byte(encoded), &rules); err != nil {
			t.Fatal(err)
		}
		if err := rules.refusal(); err == nil || !strings.Contains(err.Error(), expected) {
			t.Errorf("%s gave %v in place of %q", encoded, err, expected)
		}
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
	// generate-configuration names the arguments that are bit masks.
	source, err := os.ReadFile("../generator/generate-configuration/arguments.go")
	if err != nil {
		t.Fatal(err)
	}
	masks := regexp.MustCompile(`slices\.Contains\(\[\]string\{(.*)\}, name\)`).FindStringSubmatch(string(source))
	if masks == nil {
		t.Fatal("generate-configuration's list of mask arguments is absent")
	}
	for name, allowed := range allowedArguments {
		for argument, value := range allowed.arguments {
			if value.mask != strings.Contains(masks[1], strconv.Quote(argument)) {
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
