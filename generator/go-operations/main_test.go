package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
)

// The numbers are the kernel's: sync_file_range is 84 in arm64's table, where the kernel names it
// sync_file_range2 as well, and 277 in amd64's.
func TestSyncFileRangeReachesTheFilter(t *testing.T) {
	commands := t.TempDir()
	build := exec.Command("go", "build", "-o", commands+string(filepath.Separator), ".", "../allowed-syscalls")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, output)
	}
	for _, program := range []string{"./testdata/sync-file-range-syscall", "./testdata/sync-file-range-unix"} {
		for architecture, number := range map[string]int64{"arm64": 84, "amd64": 277} {
			t.Run(program+" "+architecture, func(t *testing.T) {
				// Each run of go-operations is a new process, whose maps take a new order.
				for run := 0; run < 3; run++ {
					operations := exec.Command(filepath.Join(commands, "go-operations"), program)
					operations.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+architecture)
					list, err := operations.Output()
					if err != nil {
						t.Fatalf("go-operations: %v", err)
					}
					listPath := filepath.Join(t.TempDir(), "program.list")
					if err := os.WriteFile(listPath, list, 0o644); err != nil {
						t.Fatal(err)
					}
					encoded, err := exec.Command(filepath.Join(commands, "allowed-syscalls"), architecture, listPath).CombinedOutput()
					if err != nil {
						t.Fatalf("allowed-syscalls: %v\n%s", err, encoded)
					}
					var entry struct {
						AllowedSyscalls []int64 `json:"allowed_syscalls"`
					}
					if err := json.Unmarshal(encoded, &entry); err != nil {
						t.Fatal(err)
					}
					if !slices.Contains(entry.AllowedSyscalls, number) {
						t.Fatalf("the filter lacks %d: %v", number, entry.AllowedSyscalls)
					}
				}
			})
		}
	}
}
