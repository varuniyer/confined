package main

import (
	"os"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

func init() {
	testCommands["map-executable"] = func(arguments []string) {
		file, err := os.Open(arguments[0])
		must(err)
		_, err = syscall.Mmap(int(file.Fd()), 0, int(unsafe.Sizeof(uintptr(0))), syscall.PROT_READ|syscall.PROT_EXEC, syscall.MAP_PRIVATE)
		write("/dev/stdout", map[bool]string{true: "mapped\n", false: "refused\n"}[err == nil])
	}
}

// The build links the test binary statically or dynamically, so each case states whether the block applies.
func TestLaunchBlocksExecutableMappingsOfAnyCommand(t *testing.T) {
	for settings, want := range map[string]string{
		`{"disabled_defaults": ["executable_mapping_block"]}`:                                         "mapped",
		`{"force_executable_mapping_block": true}`:                                                    "refused",
		`{"force_executable_mapping_block": true, "disabled_defaults": ["executable_mapping_block"]}`: "mapped",
	} {
		output, err := launchedOutput(t, settings, "test-command", "map-executable", os.Args[0])
		if err != nil || strings.TrimSpace(output) != want {
			t.Errorf("%s: want %s, got %q %v", settings, want, output, err)
		}
	}
}
