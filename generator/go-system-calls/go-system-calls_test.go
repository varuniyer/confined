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

// buildCommands compiles go-system-calls and allowed-system-calls into a new directory, which it returns.
func buildCommands(t *testing.T) string {
	commands := t.TempDir()
	build := exec.Command("go", "build", "-o", commands+string(filepath.Separator), ".", "../allowed-system-calls")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, output)
	}
	return commands
}

// allowedSystemCalls returns the numbers that allowed-system-calls derives for the architecture from the list
// that go-system-calls prints under the arguments.
func allowedSystemCalls(t *testing.T, commands, architecture string, arguments ...string) []int64 {
	operations := exec.Command(filepath.Join(commands, "go-system-calls"), arguments...)
	operations.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+architecture)
	list, err := operations.Output()
	if err != nil {
		t.Fatalf("go-system-calls: %v", err)
	}
	listPath := filepath.Join(t.TempDir(), "program.list")
	if err := os.WriteFile(listPath, list, 0o644); err != nil {
		t.Fatal(err)
	}
	encoded, err := exec.Command(filepath.Join(commands, "allowed-system-calls"), architecture, listPath).CombinedOutput()
	if err != nil {
		t.Fatalf("allowed-system-calls: %v\n%s", err, encoded)
	}
	var entry struct {
		AllowedSystemCalls []int64 `json:"allowed_system_calls"`
	}
	if err := json.Unmarshal(encoded, &entry); err != nil {
		t.Fatal(err)
	}
	return entry.AllowedSystemCalls
}

// The numbers are the kernel's: sync_file_range is 84 in arm64's table, where the kernel names it
// sync_file_range2 as well, and 277 in amd64's.
func TestSyncFileRangeReachesTheFilter(t *testing.T) {
	commands := buildCommands(t)
	for _, program := range []string{"./testdata/sync-file-range-system-call", "./testdata/sync-file-range-unix"} {
		for architecture, systemCallNumber := range map[string]int64{"arm64": 84, "amd64": 277} {
			t.Run(program+" "+architecture, func(t *testing.T) {
				// Each run of go-system-calls is a new process, whose maps take a new order.
				for run := 0; run < 3; run++ {
					if allowed := allowedSystemCalls(t, commands, architecture, program); !slices.Contains(allowed, systemCallNumber) {
						t.Fatalf("the filter lacks %d: %v", systemCallNumber, allowed)
					}
				}
			})
		}
	}
}

// The numbers are the kernel's: getppid is 173 in arm64's table and 110 in amd64's.
func TestANeverCalledFunctionsSystemCallStaysOutOfTheFilter(t *testing.T) {
	commands := buildCommands(t)
	for architecture, expectedNumbers := range map[string]struct{ syncFileRange, getppid int64 }{"arm64": {84, 173}, "amd64": {277, 110}} {
		t.Run(architecture, func(t *testing.T) {
			if allowed := allowedSystemCalls(t, commands, architecture, "./testdata/two-commands"); !slices.Contains(allowed, expectedNumbers.syncFileRange) || !slices.Contains(allowed, expectedNumbers.getppid) {
				t.Fatalf("the filter of every run lacks %d or %d: %v", expectedNumbers.syncFileRange, expectedNumbers.getppid, allowed)
			}
			if allowed := allowedSystemCalls(t, commands, architecture, "-never-called", "syncCommand", "./testdata/two-commands"); slices.Contains(allowed, expectedNumbers.syncFileRange) || !slices.Contains(allowed, expectedNumbers.getppid) {
				t.Fatalf("the filter of the runs without syncCommand holds %d or lacks %d: %v", expectedNumbers.syncFileRange, expectedNumbers.getppid, allowed)
			}
		})
	}
	refusal, err := exec.Command(filepath.Join(commands, "go-system-calls"), "-never-called", "syncCommand,absent", "./testdata/two-commands").CombinedOutput()
	if err == nil || !strings.Contains(string(refusal), "absent") {
		t.Fatalf("go-system-calls took a function that the program lacks: %v\n%s", err, refusal)
	}
}

// The two numbers are those of arm64's table.
const arm64SyncFileRange, arm64Getppid = 84, 173

func TestABranchThatTheStartArgumentsSkipStaysOutOfTheFilter(t *testing.T) {
	commands := buildCommands(t)
	for _, program := range []string{"./testdata/two-commands", "./testdata/command-switch"} {
		t.Run(program, func(t *testing.T) {
			if allowed := allowedSystemCalls(t, commands, "arm64", program, "serve"); slices.Contains(allowed, arm64SyncFileRange) || !slices.Contains(allowed, arm64Getppid) {
				t.Fatalf("the filter of the runs that start with serve holds %d or lacks %d: %v", arm64SyncFileRange, arm64Getppid, allowed)
			}
			if allowed := allowedSystemCalls(t, commands, "arm64", program, "sync"); !slices.Contains(allowed, arm64SyncFileRange) {
				t.Fatalf("the filter of the runs that start with sync lacks %d: %v", arm64SyncFileRange, allowed)
			}
		})
	}
}

func TestFilterLeavesOutTheNewFunctionOfAPoolThatNothingTakesFrom(t *testing.T) {
	if allowed := allowedSystemCalls(t, buildCommands(t), "arm64", "./testdata/pools"); slices.Contains(allowed, arm64SyncFileRange) || !slices.Contains(allowed, arm64Getppid) {
		t.Fatalf("the filter holds %d or lacks %d: %v", arm64SyncFileRange, arm64Getppid, allowed)
	}
}

// The values are the kernel's: the levels 1 and 6, the names SO_KEEPALIVE 9 and TCP_NODELAY 1, and the
// protections PROT_READ 1 and PROT_WRITE 2.
func TestArgumentsAreTracedToTheirConstants(t *testing.T) {
	commands := buildCommands(t)
	for _, architecture := range []string{"arm64", "amd64"} {
		operations := exec.Command(filepath.Join(commands, "go-system-calls"), "./testdata/arguments")
		operations.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+architecture)
		printed, err := operations.Output()
		if err != nil {
			t.Fatalf("go-system-calls: %v", err)
		}
		lines := strings.Split(string(printed), "\n")
		for _, expected := range []string{"argument prctl option=3", "argument prctl option=7", "argument setsockopt level=6 optname=1",
			"argument setsockopt level=1 optname=9", "argument setsockopt level=1", "argument mprotect prot=1", "argument mprotect prot=3"} {
			if !slices.Contains(lines, expected) {
				t.Errorf("%s: the list lacks %q", architecture, expected)
			}
		}
		for _, call := range []string{"setsockopt optname", "madvise advice"} {
			if !slices.ContainsFunc(lines, func(line string) bool {
				return strings.HasPrefix(line, "unrestricted "+call+" in ") && strings.Contains(line, "arguments")
			}) {
				t.Errorf("%s: the list lacks an unrestricted line for %s of the program:\n%s", architecture, call, printed)
			}
		}
		// A combination of one call's level with another's name would widen the pairs.
		if slices.Contains(lines, "argument setsockopt level=6 optname=9") {
			t.Errorf("%s: the list pairs a level with another call's name", architecture)
		}
	}
}

func TestFilterHoldsTheCallsThatReflectionUnsafeMemoryALinknameAndAssemblyReach(t *testing.T) {
	commands := buildCommands(t)
	for program, expected := range map[string]struct{ held, lacked []int64 }{
		"method-lookup-by-index":          {held: []int64{arm64Getppid}},
		"method-lookup-by-name":           {held: []int64{arm64Getppid}, lacked: []int64{arm64SyncFileRange}},
		"function-called-by-reflection":   {held: []int64{arm64Getppid}},
		"interface-read-by-reflection":    {held: []int64{arm64Getppid}},
		"function-read-by-reflection":     {held: []int64{arm64Getppid}},
		"function-through-unsafe-pointer": {held: []int64{arm64Getppid}},
		"function-behind-retyped-pointer": {held: []int64{arm64Getppid}},
		"function-through-unsafe-slice":   {held: []int64{arm64Getppid}},
		"pushed-function":                 {held: []int64{arm64Getppid}},
		"linked-variable":                 {held: []int64{arm64Getppid}},
		"assembly":                        {held: []int64{arm64Getppid, arm64SyncFileRange}},
	} {
		t.Run(program, func(t *testing.T) {
			allowed := allowedSystemCalls(t, commands, "arm64", "./testdata/"+program)
			for _, number := range expected.held {
				if !slices.Contains(allowed, number) {
					t.Errorf("the filter lacks %d: %v", number, allowed)
				}
			}
			for _, number := range expected.lacked {
				if slices.Contains(allowed, number) {
					t.Errorf("the filter holds %d, which nothing calls: %v", number, allowed)
				}
			}
		})
	}
}

// timers holds setitimer, timer_create, timer_settime, and timer_delete, which the runtime's assembly defines, and
// amd64's spells the first define SYS_setittimer. The kernel's signal trampoline makes rt_sigreturn, and the
// runtime calls socket and connect on Android alone.
func TestFilterHoldsTheRuntimesAssemblyCallsThatTheProgramReaches(t *testing.T) {
	commands := buildCommands(t)
	for architecture, numbers := range map[string]struct {
		timers                       []int64
		rtSigreturn, socket, connect int64
	}{"arm64": {[]int64{103, 107, 110, 111}, 139, 198, 203}, "amd64": {[]int64{38, 222, 223, 226}, 15, 41, 42}} {
		unprofiled := allowedSystemCalls(t, commands, architecture, "./testdata/two-commands")
		profiled := allowedSystemCalls(t, commands, architecture, "./testdata/cpu-profile")
		for _, timerCall := range numbers.timers {
			if slices.Contains(unprofiled, timerCall) || !slices.Contains(profiled, timerCall) {
				t.Errorf("%s: the timer call %d is in the filter of the program without a profile or outside that of the program with one", architecture, timerCall)
			}
		}
		for _, allowed := range [][]int64{unprofiled, profiled} {
			if slices.Contains(allowed, numbers.socket) || slices.Contains(allowed, numbers.connect) || !slices.Contains(allowed, numbers.rtSigreturn) {
				t.Errorf("%s: the filter holds socket or connect or lacks rt_sigreturn: %v", architecture, allowed)
			}
		}
	}
}

// The option reaches prctl through a call that the analysis cannot follow, so the list must say that it is unrestricted.
func TestAnArgumentOfAnUnfollowedCallIsUnrestricted(t *testing.T) {
	operations := exec.Command(filepath.Join(buildCommands(t), "go-system-calls"), "./testdata/function-through-unsafe-pointer")
	operations.Env = append(os.Environ(), "GOOS=linux", "GOARCH=arm64")
	printed, err := operations.Output()
	if err != nil {
		t.Fatalf("go-system-calls: %v", err)
	}
	if !slices.ContainsFunc(strings.Split(string(printed), "\n"), func(line string) bool {
		return strings.HasPrefix(line, "unrestricted prctl option in ") && strings.Contains(line, "function-through-unsafe-pointer.option")
	}) {
		t.Errorf("the list lacks an unrestricted line for the option:\n%s", printed)
	}
}
