package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// everySystemCall is an allowed_system_calls list of each number from 0 to 599, under which a process runs
// through the launch image and its filter allows each call.
var everySystemCall = func() string {
	callList := "0"
	for call := 1; call < 600; call++ {
		callList += "," + strconv.Itoa(call)
	}
	return callList
}()

const blockPassedOver = "confined: metadata block: passed over, because the kernel keeps BPF programs from a user namespace\n"

// The test binary becomes the init as PID 1, where the test command that performAsPID1 starts executes it, as the
// launch image, and as each test command that a configuration names.
func TestMain(testSuite *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == "test-command" {
		testCommands[os.Args[2]](os.Args[3:])
		os.Exit(0)
	}
	// The test binary under this name stands for the program that a switch_root step executes.
	if filepath.Base(os.Args[0]) == "confined-test-new-init" {
		fmt.Fprint(os.Stderr, "new init:\n"+mdweFlags()+"\n"+executableMemory()+"end of the report\n")
		os.Exit(0)
	}
	// The test binary under this name stands in the connection limiter's place.
	if filepath.Base(os.Args[0]) == "connection-limiter" {
		fmt.Fprintln(os.Stderr, "in the helper's place, "+mdweFlags())
		time.Sleep(time.Minute)
	}
	// The test binary under this name stands in the subreaper's place and logs what the subreaper could reach.
	if filepath.Base(os.Args[0]) == "subreaper" {
		_, errOpen := os.Open("/etc/confined.json")
		_, errConnect := net.Dial("tcp", "127.0.0.1:1")
		_, errDatagram := net.Dial("udp", "127.0.0.1:1")
		_, errUnix := net.Dial("unix", "/run/absent")
		_, _, errIoctl := syscall.Syscall(syscall.SYS_IOCTL, 2, 0x5401, uintptr(unsafe.Pointer(&[64]byte{})))
		fmt.Fprintf(os.Stderr, "in the subreaper's place: %v, %v, %v, %v, %v\nin the subreaper's place, %s\n", errOpen, errConnect, errDatagram, errUnix, errIoctl, mdweFlags())
		time.Sleep(time.Minute)
	}
	if len(os.Args) > 1 && os.Args[1] == "reach" {
		reach(os.Args[2:])
		os.Exit(0)
	}
	// The test binary under this argument connects to the address and stays.
	if len(os.Args) > 2 && os.Args[1] == "connect-and-stay" {
		net.Dial("tcp4", os.Args[2])
		time.Sleep(time.Minute)
		os.Exit(0)
	}
	// The test binary under this argument writes the addresses of its descriptors 3, 4, and 5 and the answer
	// to a new socket to each connection that it accepts on the descriptors 3 and 5, one on each.
	if len(os.Args) > 1 && os.Args[1] == "accept" {
		var listeners []net.Listener
		var report string
		for descriptor := 3; descriptor <= 5; descriptor++ {
			listener, err := net.FileListener(os.NewFile(uintptr(descriptor), "listener"))
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			listeners = append(listeners, listener)
			report += listener.Addr().Network() + " " + listener.Addr().String() + "\n"
		}
		_, errSocket := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
		report += fmt.Sprintln(errSocket)
		for _, listener := range []net.Listener{listeners[0], listeners[2]} {
			connection, err := listener.Accept()
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			connection.Write([]byte(report))
			connection.Close()
		}
		os.Exit(0)
	}
	// The test binary under this argument listens on a TCP socket that it has not bound.
	if len(os.Args) > 1 && os.Args[1] == "listen-unbound" {
		socket, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
		if err == nil {
			err = syscall.Listen(socket, 1)
		}
		fmt.Println(err)
		os.Exit(0)
	}
	// The test binary under this argument tries each way to memory that is writable and executable.
	if len(os.Args) > 2 && os.Args[1] == "executable-memory" {
		os.WriteFile(os.Args[2], []byte(executableMemory()), 0o644)
		os.Exit(0)
	}
	// The init logs only a status for a service, and this line adds the signal that ended the command.
	if len(os.Args) > 2 && os.Args[1] == "print-end" {
		command := exec.Command(os.Args[2], os.Args[3:]...)
		command.Stdout, command.Stderr = os.Stdout, os.Stderr
		fmt.Println(command.Run(), command.ProcessState)
		os.Exit(0)
	}
	// The test binary under this argument sends a signal and connects to an abstract socket, each inside
	// and outside the domain that the launch image made, reads the environment of PID 1, and writes the six
	// errors and its no-new-privileges line to the file. Another service writes its process number to other-service.
	if len(os.Args) > 3 && os.Args[1] == "signals-and-abstract-sockets" {
		child := exec.Command("/bin/sleep", "30")
		child.Start()
		own, _ := net.Listen("unix", "@confined-test-inside-"+os.Args[3])
		inside, errInside := net.Dial("unix", own.Addr().String())
		_, errOutside := net.Dial("unix", "@confined-test-outside-"+os.Args[3])
		var otherService int
		for deadline := time.Now().Add(10 * time.Second); otherService == 0 && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			written, _ := os.ReadFile("other-service")
			fmt.Sscan(string(written), &otherService)
		}
		status, _ := os.ReadFile("/proc/self/status")
		_, errEnvironment := os.ReadFile("/proc/1/environ")
		os.WriteFile(os.Args[2], []byte(fmt.Sprintf("a signal to its child: %v\na signal to PID 1: %v\na signal to another service: %v\na connection to its own abstract socket: %v\na connection to an abstract socket of another process: %v\nthe environment of PID 1: %v\n%s\n",
			child.Process.Signal(syscall.SIGTERM), syscall.Kill(1, 0), syscall.Kill(otherService, 0), errInside, errOutside, errEnvironment, regexp.MustCompile(`NoNewPrivs:\t\d`).Find(status))), 0o644)
		inside.Close()
		os.Exit(0)
	}
	// The test binary under this argument makes the calls of the filter's fixed rules and writes their errors.
	if len(os.Args) > 2 && os.Args[1] == "namespace-and-terminal-calls" {
		callNumbers := systemCallNumbers[runtime.GOARCH]
		var character, attributes [64]byte
		_, _, errSetns := syscall.RawSyscall(uintptr(callNumbers.setns), 0, 0, 0)
		_, _, errClone3 := syscall.RawSyscall(uintptr(callNumbers.clone3), 0, 0, 0)
		_, _, errInput := syscall.RawSyscall(syscall.SYS_IOCTL, 0, 0x5412, uintptr(unsafe.Pointer(&character)))
		_, _, errAttributes := syscall.RawSyscall(syscall.SYS_IOCTL, 0, 0x5401, uintptr(unsafe.Pointer(&attributes)))
		os.WriteFile(os.Args[2], []byte(fmt.Sprintf("unshare with CLONE_NEWNET: %v\nunshare with CLONE_FS: %v\nsetns: %v\nclone3: %v\nioctl with TIOCSTI: %v\nioctl with TCGETS: %v\na child process: %v\n",
			syscall.Unshare(syscall.CLONE_NEWNET), syscall.Unshare(syscall.CLONE_FS), errSetns, errClone3, errInput, errAttributes, exec.Command("/bin/true").Run())), 0o644)
		os.Exit(0)
	}
	// The test binary under this argument asks for four sockets and prints each error.
	if len(os.Args) > 1 && os.Args[1] == "sockets" {
		for _, kind := range [][2]int{{syscall.AF_UNIX, syscall.SOCK_STREAM}, {syscall.AF_INET, syscall.SOCK_STREAM}, {syscall.AF_INET, syscall.SOCK_DGRAM}, {syscall.AF_NETLINK, syscall.SOCK_RAW}} {
			_, err := syscall.Socket(kind[0], kind[1], 0)
			fmt.Println(err)
		}
		os.Exit(0)
	}
	// The test binary under this argument connects two UDP sockets and binds a third, and prints each result.
	if len(os.Args) > 1 && os.Args[1] == "datagrams" {
		for _, port := range []int{53, 54} {
			_, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
			fmt.Println(errors.Is(err, syscall.EACCES), err == nil)
		}
		_, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 48317})
		fmt.Println(errors.Is(err, syscall.EACCES), err == nil)
		os.Exit(0)
	}
	// The test binary under this argument writes to every page of 256 MiB.
	if len(os.Args) > 1 && os.Args[1] == "fill-memory" {
		memory := make([]byte, 256<<20)
		for page := 0; page < len(memory); page += 4096 {
			memory[page] = 1
		}
		fmt.Println("filled", len(memory), "bytes")
		os.Exit(0)
	}
	// The launch image of a command with this last argument stays as it is.
	if len(os.Args) > 1 && os.Args[1] == "launch" && os.Args[len(os.Args)-1] == "launch-never-executes" {
		time.Sleep(time.Hour)
	}
	if os.Getpid() == 1 || len(os.Args) > 1 && (os.Args[1] == "launch" || os.Args[1] == "run") {
		// A test's first step writes the seconds of both pauses, and the image of its execute_again step reads them.
		var first, longest int
		if pauses, err := os.ReadFile("restart-pauses"); err == nil {
			fmt.Sscan(string(pauses), &first, &longest)
			firstPause, longestPause = time.Duration(first)*time.Second, time.Duration(longest)*time.Second
		}
		// Under this argument PID 1 keeps one processor of those it may run on. The mask belongs to the
		// thread, which the exec under the name execute_again keeps, so the runtime of that image counts one.
		if os.Getpid() == 1 && slices.Contains(os.Args, "one-processor") {
			var processors [128]uint64
			syscall.RawSyscall(syscall.SYS_SCHED_GETAFFINITY, 0, unsafe.Sizeof(processors), uintptr(unsafe.Pointer(&processors)))
			for index, word := range processors {
				if word != 0 {
					processors = [128]uint64{}
					processors[index] = word & -word
					break
				}
			}
			syscall.RawSyscall(syscall.SYS_SCHED_SETAFFINITY, 0, unsafe.Sizeof(processors), uintptr(unsafe.Pointer(&processors)))
		}
		// The exec under the name execute_again drops the arguments and the environment, so PID 1 keeps a file.
		if slices.Contains(os.Args, "deny-by-default") {
			write("deny-by-default", "")
		}
		_, errDenied := os.Stat("deny-by-default")
		skipDenyByDefault = os.Getenv("DENY_BY_DEFAULT") == "" && errDenied != nil
		if os.Getpid() == 1 && os.Args[0] == "execute_again" || len(os.Args) > 1 && os.Args[1] == "run" {
			// The init, or a run, writes what it holds itself once a step or the environment asks for it.
			file := os.Getenv("CONFINED_TEST_OWN_MEMORY")
			if _, err := os.Stat("report-own-memory"); err == nil {
				file = "own-memory"
			}
			if file != "" {
				go func() {
					for strings.HasPrefix(mdweFlags(), "flags 0 ") {
						time.Sleep(time.Millisecond)
					}
					os.WriteFile(file, []byte(mdweFlags()+"\n"+executableMemory()), 0o644)
				}()
			}
		}
		main()
	}
	skipDenyByDefault = true
	os.Exit(testSuite.Run())
}

// A test sets whileRunning to act on its init, whose working directory the function takes, before done is
// there. The test resets it to nil in a cleanup, so no later test runs it.
var whileRunning func(directory string)

// initProcessNumber is the number that the init of performAsPID1 has outside its PID namespace.
var initProcessNumber int

// performAsPID1 runs a copy of the test binary as PID 1 of new PID and mount namespaces, with the configuration at
// /etc/confined.json, under umask 0 and an environment as a kernel command line can give. It returns the
// init's working directory once a step or a service of the configuration has made done there.
func performAsPID1(t *testing.T, binary, configuration string, arguments ...string) string {
	if os.Getuid() != 0 {
		t.Skip("a new PID namespace and a mount take user 0")
	}
	directory := t.TempDir()
	if err := os.WriteFile(directory+"/confined.json", []byte(configuration), 0o644); err != nil {
		t.Fatal(err)
	}
	initCommand := exec.Command(os.Args[0], append([]string{"test-command", "set-up-machine", binary}, arguments...)...)
	// The init writes its kernel settings into files of the test, so the testing machine keeps its own.
	for _, setting := range append([]kernelSetting{{name: "kernel.modules_disabled"}, {name: "kernel.modprobe"}}, kernelSettings...) {
		file := directory + "/sys/" + strings.ReplaceAll(setting.name, ".", "/")
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	initCommand.Dir = directory
	// The /dev of the init's namespace holds null alone, so the init logs to its standard error.
	logged, err := os.Create(directory + "/logged")
	if err != nil {
		t.Fatal(err)
	}
	initCommand.Stderr = logged
	// The user namespace maps every number of the test's own to itself. The init holds each capability inside
	// it alone, so an init that fails leaves the root filesystem writable and the machine running.
	ownIdentifierRanges, err := os.ReadFile("/proc/self/uid_map")
	if err != nil {
		t.Fatal(err)
	}
	var everyIdentifierRange []syscall.SysProcIDMap
	for _, extent := range strings.Split(strings.TrimSpace(string(ownIdentifierRanges)), "\n") {
		var first, outside, count int
		fmt.Sscan(extent, &first, &outside, &count)
		everyIdentifierRange = append(everyIdentifierRange, syscall.SysProcIDMap{ContainerID: first, HostID: first, Size: count})
	}
	initCommand.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWPID | syscall.CLONE_NEWUSER, Unshareflags: syscall.CLONE_NEWNS,
		UidMappings: everyIdentifierRange, GidMappings: everyIdentifierRange, GidMappingsEnableSetgroups: true}
	if err := initCommand.Start(); err != nil {
		t.Fatal(err)
	}
	initProcessNumber = initCommand.Process.Pid
	t.Cleanup(func() {
		initCommand.Process.Kill()
		initCommand.Wait()
	})
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(10 * time.Millisecond) {
		if whileRunning != nil {
			whileRunning(directory)
		}
		if _, err := os.Stat(directory + "/done"); err == nil {
			return directory
		}
		if time.Now().After(deadline) {
			output, _ := os.ReadFile(directory + "/logged")
			t.Fatalf("the init made no done file and logged %q", output)
		}
	}
}

func TestStepInheritsUmask022(t *testing.T) {
	directory := performAsPID1(t, os.Args[0], `{"steps": [{"run_command": ["/bin/touch", "done"]}]}`)
	made, err := os.Stat(directory + "/done")
	if err != nil {
		t.Fatal(err)
	}
	if mode := made.Mode().Perm(); mode != 0o644 {
		t.Errorf("a step under umask 0 at the init's start made a file with mode %o", mode)
	}
}

// The argument is a word that a kernel command line can pass to PID 1.
func TestPID1IgnoresAnArgumentAndContinuesAfterAnExecuteAgainStep(t *testing.T) {
	directory := performAsPID1(t, os.Args[0], `{"steps": [{"run_command": `+testCommandList("append", "first-step", "performed\n")+`}, {"execute_again": true}, {"run_command": ["/bin/touch", "done"]}]}`, "no_timer_check")
	performed, err := os.ReadFile(directory + "/first-step")
	if err != nil {
		t.Fatal(err)
	}
	if string(performed) != "performed\n" {
		t.Errorf("the first step wrote %q", performed)
	}
}

func TestWritersClosedOnceNoWriteEndIsOpen(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if _, err := writer.WriteString("unread\n"); err != nil {
		t.Fatal(err)
	}
	if writersClosed(reader) {
		t.Error("a pipe with an open write end counts as closed")
	}
	writer.Close()
	if !writersClosed(reader) {
		t.Error("a pipe that holds bytes after its last write end closed counts as open")
	}
}

// The execute_again step follows the last line of the step before it at once.
func TestInitLogsEveryLineOfAStepBeforeAnExecuteAgainStep(t *testing.T) {
	directory := performAsPID1(t, os.Args[0], `{"steps": [{"run_command": ["/usr/bin/seq", "1", "20000"]}, {"execute_again": true}, {"run_command": ["/bin/touch", "done"]}]}`)
	logged, err := os.ReadFile(directory + "/logged")
	if err != nil {
		t.Fatal(err)
	}
	if lines := strings.Count(string(logged), "confined: /usr/bin/seq: "); lines != 20000 {
		t.Errorf("the init logged %d of the step's 20000 lines", lines)
	}
}

// The first step gives the init's file the set-group-ID bit, so the exec of each execute_again step is a secure
// one, as an exec into another SELinux domain is. The last step shows the group and what the second gave.
func TestInitContinuesAfterAnExecuteAgainStepThroughASecureExec(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("a file with the set-group-ID bit of another group takes user 0")
	}
	binary := t.TempDir() + "/init"
	content, err := os.ReadFile(os.Args[0])
	if err == nil {
		err = os.WriteFile(binary, content, 0o755)
	}
	if err == nil {
		err = os.Chown(binary, 0, 1)
	}
	if err != nil {
		t.Fatal(err)
	}
	directory := performAsPID1(t, binary, `{"steps": [{"run_command": ["/bin/chmod", "2755", "`+binary+`"], "capabilities": ["CAP_FSETID"]}, {"execute_again": true}, {"execute_again": true},
		{"run_command": `+testCommandList("record-group-and-environment")+`, "capabilities": ["CAP_SYS_PTRACE", "CAP_DAC_READ_SEARCH"]}]}`)
	for file, expected := range map[string]string{"group": "Gid:\t0\t1\t1\t1\n", "environment": pathAssignment + "\x00"} {
		if content, err := os.ReadFile(directory + "/" + file); err != nil || string(content) != expected {
			t.Errorf("PID 1 after two secure execs read the %s %q %v", file, content, err)
		}
	}
}

// The sleep holds the first step's output open for longer than performAsPID1 waits.
func TestInitGoesOnAfterAStepWhoseChildHoldsItsOutput(t *testing.T) {
	performAsPID1(t, os.Args[0], `{"steps": [{"run_command": `+testCommandList("leave-sleep")+`}, {"run_command": ["/bin/touch", "done"]}]}`)
}

// Each process writes the environment that it started with, or that another process started with.
func TestEveryProcessStartsWithTheStatedEnvironment(t *testing.T) {
	own, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Dir(own) + "/subreaper"); err != nil {
		t.Skip("the subreaper and the connection limiter lie beside the test binary only after go build -o")
	}
	directory := performAsPID1(t, os.Args[0], `{"steps": [{"run_command": `+testCommandList("record-environment-and-start-recording")+`, "capabilities": ["CAP_SYS_PTRACE", "CAP_DAC_READ_SEARCH"]}],
		"services": [{"name": "confined-test", "command": `+testCommandList("record-environment-and-sleep")+`,
		"environment": ["OF_THE_SERVICE=1"], "limited_listen": [{"address": "127.0.0.1:48211", "sources": ["127.0.0.0/8"], "connections_per_minute": 1, "open_connections": 1, "block_seconds": 1,
			"user_number": 2001, "group_number": 2001, "allowed_system_calls": [`+everySystemCall+`]}]}], "drop_privileges": {"user_number": 990, "group_number": 990}}`)
	for process, expected := range map[string]string{"step": pathAssignment + "\x00", "service": pathAssignment + "\x00OF_THE_SERVICE=1\x00", "helper": pathAssignment + "\x00", "subreaper": pathAssignment + "\x00"} {
		if environment, err := os.ReadFile(directory + "/" + process); err != nil || string(environment) != expected {
			t.Errorf("the %s started with the environment %q %v", process, environment, err)
		}
	}
}

// launchedStatus returns /proc/self/status of a cat that the launch image of the test binary becomes.
func launchedStatus(t *testing.T, settings string) string {
	launched := exec.Command(os.Args[0], "launch", settings, "/bin/cat", "/proc/self/status")
	launched.Stderr = os.Stderr
	status, err := launched.Output()
	if err != nil {
		t.Fatal(err)
	}
	return string(status)
}

func TestLaunchWithUserAndGroupNumbersEmptiesEveryCapabilitySet(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("taking user and group numbers takes user 0")
	}
	status := launchedStatus(t, `{"user_number": 1001, "group_number": 1002}`)
	for _, line := range []string{"Uid:\t1001\t1001\t1001\t1001", "Gid:\t1002\t1002\t1002\t1002", "CapInh:\t0000000000000000", "CapPrm:\t0000000000000000",
		"CapEff:\t0000000000000000", "CapBnd:\t0000000000000000", "CapAmb:\t0000000000000000", "NoNewPrivs:\t1"} {
		if !strings.Contains(status, "\n"+line+"\n") {
			t.Errorf("the status of a launch with user and group numbers lacks the line %q", line)
		}
	}
}

func TestLaunchEmptiesTheSupplementaryGroups(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("changing the supplementary groups takes user 0")
	}
	launched := exec.Command(os.Args[0], "launch", "{}", "/bin/cat", "/proc/self/status")
	launched.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Groups: []uint32{1001}}}
	if status, err := launched.Output(); err != nil || !regexp.MustCompile(`\nGroups:\s*\n`).Match(status) {
		t.Errorf("a launch from a process of group 1001 read %q %v", status, err)
	}
}

func TestLaunchOfUser0WithoutACapabilityListEmptiesEveryCapabilitySet(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("dropping capabilities takes user 0")
	}
	status := launchedStatus(t, `{}`)
	for _, line := range []string{"CapPrm:\t0000000000000000", "CapEff:\t0000000000000000", "CapBnd:\t0000000000000000", "NoNewPrivs:\t0", "Seccomp:\t2"} {
		if !strings.Contains(status, "\n"+line+"\n") {
			t.Errorf("the status of a launch of user 0 lacks the line %q", line)
		}
	}
}

func TestInitLogsTheFailedFirstStartOfAServiceWithoutWait(t *testing.T) {
	directory := performAsPID1(t, os.Args[0], `{"services": [
		{"name": "first", "command": ["/bin/true"], "user_number": 1001, "group_number": 1001, "owned_directories": ["/dev/null/first"]},
		{"name": "second", "command": ["/bin/touch", "done"], "wait": true}]}`)
	logged, err := os.ReadFile(directory + "/logged")
	if err != nil {
		t.Fatal(err)
	}
	if line := "confined: first: the first start failed: /dev/null/first: not a directory\n"; !strings.Contains(string(logged), line) {
		t.Errorf("the init logged %q, which lacks %q", logged, line)
	}
	if strings.Contains(string(logged), "confined: first: ended with status") {
		t.Errorf("the init logged %q, with a status of the command that it never started", logged)
	}
}

func TestInitKeepsNoDescriptorOfAChildThatEnded(t *testing.T) {
	directory := performAsPID1(t, os.Args[0], `{"steps": [{"run_command": `+testCommandList("start-recording-descriptors")+`, "capabilities": ["CAP_SYS_PTRACE", "CAP_DAC_READ_SEARCH"]}],
		"services": [{"name": "first", "every_seconds": 1, "command": `+testCommandList("touch-on-second-run")+`}]}`)
	descriptors, err := os.ReadFile(directory + "/descriptors")
	if err != nil {
		t.Fatal(err)
	}
	// After the second run, the list holds one descriptor of a process for each child that the init still refers to.
	if strings.Contains(string(descriptors), "pidfd") || !strings.Contains(string(descriptors), " 0 -> ") {
		t.Errorf("the init holds %s", descriptors)
	}
}

func TestInitStartsARestartServiceOnceItsListenPortIsFree(t *testing.T) {
	occupiedListener, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(occupiedListener.Addr().String())
	// The init tries at its start, five seconds later, and ten seconds after that, when the port is free.
	time.AfterFunc(7*time.Second, func() { occupiedListener.Close() })
	directory := performAsPID1(t, os.Args[0], `{"services": [{"name": "first", "command": ["/bin/touch", "done"], "restart": true, "listen": ["tcp:`+port+`"]}]}`)
	failure := "listening on tcp:" + port + ": listen tcp :" + port + ": bind: address already in use\n"
	// The command makes the done file before the init logs its end.
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		logged, err := os.ReadFile(directory + "/logged")
		if strings.HasPrefix(string(logged), blockPassedOver+"confined: first: the first start failed: "+failure+"confined: services: all started\nconfined: first: the start failed: "+failure+"confined: first: the next start follows in 10 seconds\nconfined: first: ended") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the init logged %q %v", logged, err)
		}
	}
}

func TestInitPassesItsUnixSocketsInListOrderToEveryStartOfAServiceThatMakesNoSocket(t *testing.T) {
	// A directory under a short name keeps each socket's path within the kernel's 107 bytes.
	sockets, err := os.MkdirTemp("", "s")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sockets) })
	first, second := sockets+"/first", sockets+"/second"
	// The first path holds the socket file of an earlier listener.
	stale, err := net.Listen("unix", first)
	if err != nil {
		t.Fatal(err)
	}
	stale.(*net.UnixListener).SetUnlinkOnClose(false)
	stale.Close()
	free, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(free.Addr().String())
	free.Close()
	performAsPID1(t, os.Args[0], `{"steps": [{"run_command": `+testCommandList("write", "restart-pauses", "1 4\n")+`}, {"execute_again": true}],
		"services": [{"name": "first", "command": ["`+os.Args[0]+`", "accept"], "restart": true, "allowed_sockets": [],
			"listen": ["unix:`+first+`", "tcp:`+port+`", "unix:`+second+`"]},
		{"name": "last", "command": ["/bin/touch", "done"]}]}`)
	for _, path := range []string{first, second} {
		if information, err := os.Lstat(path); err != nil || information.Mode() != os.ModeSocket|0o666 {
			t.Errorf("%s is %v %v", path, information, err)
		}
	}
	// Each run accepts once on each path, so the third and fourth connections reach the second run.
	for _, path := range []string{first, second, first, second} {
		connection, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		connection.SetDeadline(time.Now().Add(10 * time.Second))
		report, err := io.ReadAll(connection)
		connection.Close()
		expected := "unix " + first + "\ntcp [::]:" + port + "\nunix " + second + "\noperation not permitted\n"
		if err != nil || string(report) != expected {
			t.Errorf("%s answered %q %v in place of %q", path, report, err, expected)
		}
	}
}

func TestInitEndsTheLimiterOfAnAttemptWhoseNextSocketFailed(t *testing.T) {
	own, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Dir(own) + "/connection-limiter"); err != nil {
		t.Skip("the connection limiter lies beside the test binary only after go build -o")
	}
	free, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	free.Close()
	occupiedListener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { whileRunning = nil; occupiedListener.Close() })
	whileRunning = func(directory string) {
		if logged, _ := os.ReadFile(directory + "/logged"); strings.Count(string(logged), "bind: address already in use\n") >= 3 {
			occupiedListener.Close()
		}
	}
	limitedListenFragment := `"sources": ["127.0.0.0/8"], "connections_per_minute": 1, "open_connections": 1, "block_seconds": 1, "group_number": 2001, "allowed_system_calls": [` + everySystemCall + `]`
	// The address becomes free once the log holds three failed attempts, and the init's next attempt takes it.
	directory := performAsPID1(t, os.Args[0], `{"steps": [{"run_command": `+testCommandList("write-pauses-and-record-limiters")+`, "capabilities": ["CAP_SYS_PTRACE", "CAP_DAC_READ_SEARCH"]}, {"execute_again": true}],
		"services": [{"name": "confined-test", "every_seconds": 1, "command": `+testCommandList("touch-and-sleep", "started", "60")+`,
		"limited_listen": [{"address": "`+free.Addr().String()+`", "user_number": 2001, `+limitedListenFragment+`}, {"address": "`+occupiedListener.Addr().String()+`", "user_number": 2002, `+limitedListenFragment+`}]}]}`)
	logged, err := os.ReadFile(directory + "/logged")
	if err != nil {
		t.Fatal(err)
	}
	failure := "failed: listening on " + occupiedListener.Addr().String() + ": listen tcp4 " + occupiedListener.Addr().String() + ": bind: address already in use\n"
	if attempts := strings.Count(string(logged), failure); attempts != 3 || !strings.HasSuffix(string(logged), failure+"confined: confined-test: the next start follows in 4 seconds\n") {
		t.Errorf("the init logged %q", logged)
	}
	// The init holds the TCP socket of each limiter, the two Unix sockets of the service, both ends of the call
	// socket for call notifications of all three, and the output of all three. A failed attempt leaves none behind.
	for file, expected := range map[string]string{"limiters": "\n\n", "cgroups": "2\n", "sockets": "10\n", "pipes": "3\n"} {
		if content, err := os.ReadFile(directory + "/" + file); err != nil || string(content) != expected {
			t.Errorf("%s holds %q %v", file, content, err)
		}
	}
}

func TestRestartPauseDoublesToTheLongestAndStartsOverAfterARunThatLong(t *testing.T) {
	var pause restartPause
	var pauses []time.Duration
	for _, ran := range []time.Duration{0, 0, time.Second, 0, 0, 299 * time.Second, 0, 0, 5 * time.Minute, 0, time.Hour} {
		pauses = append(pauses, pause.next(ran)/time.Second)
	}
	if expected := []time.Duration{5, 10, 20, 40, 80, 160, 300, 300, 5, 10, 5}; !slices.Equal(pauses, expected) {
		t.Errorf("the pauses were %v seconds, other than %v", pauses, expected)
	}
}

// nextStarts returns the seconds of each pause that the init logged for the name.
func nextStarts(t *testing.T, directory, name string) []string {
	logged, err := os.ReadFile(directory + "/logged")
	if err != nil {
		t.Fatal(err)
	}
	return regexp.MustCompile("confined: "+name+": the next start follows in ([0-9]+) seconds\n").FindAllString(string(logged), -1)
}

func TestInitDoublesThePauseOfARestartServiceUntilARunLastsTheLongestPause(t *testing.T) {
	// The first four runs end at once, the fifth lasts longer than the longest pause, and the sixth ends the test.
	directory := performAsPID1(t, os.Args[0], `{"steps": [{"run_command": `+testCommandList("write", "restart-pauses", "1 8\n")+`}, {"execute_again": true}],
		"services": [{"name": "first", "restart": true, "command": `+testCommandList("record-run")+`}]}`)
	if pauses := strings.Join(nextStarts(t, directory, "first"), ""); pauses != strings.Repeat("confined: first: the next start follows in 2 seconds\n", 1)+"confined: first: the next start follows in 4 seconds\n"+"confined: first: the next start follows in 8 seconds\n" {
		t.Errorf("the init logged the pauses %q", pauses)
	}
	runs, err := os.ReadFile(directory + "/runs")
	if err != nil {
		t.Fatal(err)
	}
	var runSeconds []int
	for _, run := range strings.Fields(string(runs)) {
		second, _ := strconv.Atoi(run)
		runSeconds = append(runSeconds, second)
	}
	// The pauses are 1, 2, 4, and 8 seconds, and the pause after the long run is 1 second again.
	if len(runSeconds) != 6 || runSeconds[4]-runSeconds[0] < 14 || runSeconds[5]-runSeconds[4] > 15 {
		t.Errorf("the runs began at the seconds %v", runSeconds)
	}
}

func TestInitEndsTheProcessesThatARunLeftBeforeTheNextStart(t *testing.T) {
	for _, again := range []string{`"restart": true`, `"every_seconds": 1`} {
		directory := performAsPID1(t, os.Args[0], `{"steps": [{"run_command": `+testCommandList("write", "restart-pauses", "1 4\n")+`}, {"execute_again": true}],
			"services": [{"name": "first", `+again+`, "command": `+testCommandList("leave-sleep-and-report-the-last")+`}]}`)
		if answer, err := os.ReadFile(directory + "/signal-to-the-last"); err != nil || string(answer) != "no such process" {
			t.Errorf("under %s a signal to the sleep that the run before left gave %q %v", again, answer, err)
		}
	}
}

func TestInitDoublesThePauseOfAHelperThatKeepsFailing(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("a new PID namespace and a mount take user 0")
	}
	// The copy has no connection limiter beside it, so every start of the helper fails in the launch image.
	binary := t.TempDir() + "/init"
	content, err := os.ReadFile(os.Args[0])
	if err == nil {
		err = os.WriteFile(binary, content, 0o755)
	}
	if err != nil {
		t.Fatal(err)
	}
	directory := performAsPID1(t, binary, `{"steps": [{"run_command": `+testCommandList("write", "restart-pauses", "1 4\n")+`}, {"execute_again": true}],
		"services": [{"name": "first", "command": `+testCommandList("touch-after-lines", "3", "first-limiter: the next start follows", "done")+`,
		"limited_listen": [{"address": "127.0.0.1:48215", "sources": ["127.0.0.0/8"], "connections_per_minute": 1, "open_connections": 1, "user_number": 2001, "group_number": 2001, "allowed_system_calls": [`+everySystemCall+`]}]}]}`)
	if pauses := nextStarts(t, directory, "first-limiter"); len(pauses) < 3 || !strings.Contains(pauses[0], " 2 ") || !strings.Contains(pauses[1], " 4 ") || !strings.Contains(pauses[2], " 4 ") {
		logged, _ := os.ReadFile(directory + "/logged")
		t.Errorf("the init logged the pauses %q in %q", pauses, logged)
	}
}

// A list of ports to bind refuses a listen on an unbound socket, which would take a port of the kernel's choice,
// and a launch without a socket for call notifications refuses each one.
func TestLaunchRefusesListenUnderAListOfPortsToBind(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("dropping capabilities takes user 0")
	}
	// A port list takes net.mptcp.enabled=0, which the test writes in a network namespace of this thread
	// alone. The launches inherit it, and the thread ends with the test, which leaves it locked.
	runtime.LockOSThread()
	if err := syscall.Unshare(syscall.CLONE_NEWNET); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("/proc/sys/net/mptcp/enabled", []byte("0"), 0); err != nil {
		t.Fatal(err)
	}
	for settings, expected := range map[string]string{
		`{"bind_tcp_ports": []}`:      "operation not permitted\n",
		`{"bind_tcp_ports": [48321]}`: "operation not permitted\n",
	} {
		launched := exec.Command(os.Args[0], "launch", settings, os.Args[0], "listen-unbound")
		launched.Stderr = os.Stderr
		if answer, err := launched.Output(); err != nil || string(answer) != expected {
			t.Errorf("a launch with %s read %q %v", settings, answer, err)
		}
	}
}

// memfdCreate is the number of memfd_create.
var memfdCreate = map[string]uintptr{"arm64": 279, "amd64": 319}[runtime.GOARCH]

// executableMemory returns one line for each of three requests, with the kernel's answer to it.
func executableMemory() string {
	_, mapped := syscall.Mmap(-1, 0, 4096, syscall.PROT_READ|syscall.PROT_WRITE|syscall.PROT_EXEC, syscall.MAP_PRIVATE|syscall.MAP_ANON)
	writable, executableMapError := syscall.Mmap(-1, 0, 4096, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE|syscall.MAP_ANON)
	if executableMapError == nil {
		executableMapError = syscall.Mprotect(writable, syscall.PROT_READ|syscall.PROT_WRITE|syscall.PROT_EXEC)
	}
	// The call is memfd_create, and the file's one page is mapped executable after the write.
	name := [6]byte{'m', 'e', 'm', 'f', 'd'}
	descriptor, _, errno := syscall.Syscall(memfdCreate, uintptr(unsafe.Pointer(&name)), 0, 0)
	var fromFile error = errno
	if errno == 0 {
		if _, fromFile = syscall.Write(int(descriptor), make([]byte, 4096)); fromFile == nil {
			_, fromFile = syscall.Mmap(int(descriptor), 0, 4096, syscall.PROT_READ|syscall.PROT_EXEC, syscall.MAP_PRIVATE)
		}
	}
	return fmt.Sprintf("a writable and executable mapping: %v\nexecute permission on a writable mapping: %v\nan executable mapping of a written memory file: %v\n", mapped, executableMapError, fromFile)
}

func TestTheKernelRefusesWritableAndExecutableMemoryUnderTheInit(t *testing.T) {
	if answers := executableMemory(); strings.Count(answers, ": <nil>\n") != 3 {
		t.Skipf("without the init, the kernel answered\n%s", answers)
	}
	// The step, the service of user 0, and the service of another user each take the flag from their launch image.
	directory := performAsPID1(t, os.Args[0], `{"steps": [{"run_command": ["`+os.Args[0]+`", "executable-memory", "step"]}], "services": [
		{"name": "first", "wait": true, "disabled_defaults": ["executable_mapping_block"], "command": ["`+os.Args[0]+`", "executable-memory", "first"]},
		{"name": "second", "wait": true, "disabled_defaults": ["executable_mapping_block"], "command": ["`+os.Args[0]+`", "executable-memory", "/tmp/confined-test-executable-memory"], "user_number": 1001, "group_number": 1001},
		{"name": "third", "wait": true, "command": `+testCommandList("move-and-touch", "/tmp/confined-test-executable-memory", "second", "done")+`}]}`)
	// The step runs under the block of executable mappings, and both services go without it.
	const blocked = "a writable and executable mapping: operation not permitted\nexecute permission on a writable mapping: operation not permitted\nan executable mapping of a written memory file: operation not permitted\n"
	for file, expected := range map[string]string{"step": blocked, "first": refusedByMDWE, "second": refusedByMDWE} {
		answers, err := os.ReadFile(directory + "/" + file)
		if err != nil || string(answers) != expected {
			t.Errorf("the %s read %q %v", file, answers, err)
		}
	}
}

func TestLaunchImageReportsACommandThatFailedToExecuteUnderAnyFilter(t *testing.T) {
	// The number 1 names a call that the launch image leaves alone on both architectures.
	directory := performAsPID1(t, os.Args[0], `{"services": [
		{"name": "first", "command": ["/dev/null/first"], "allowed_system_calls": [1]},
		{"name": "second", "command": `+testCommandList("sleep-and-touch", "1", "done")+`, "wait": true}]}`)
	logged, err := os.ReadFile(directory + "/logged")
	if err != nil {
		t.Fatal(err)
	}
	if lines := blockPassedOver + "confined: first: launch: not a directory\nconfined: first: the first start failed: launch: not a directory\n"; !strings.HasPrefix(string(logged), lines) {
		t.Errorf("the init logged %q, which starts with other lines than %q", logged, lines)
	}
}

func TestInitKillsALaunchImageThatNeverExecutesItsCommand(t *testing.T) {
	directory := performAsPID1(t, os.Args[0], `{"services": [
		{"name": "first", "command": ["/bin/true", "launch-never-executes"]},
		{"name": "second", "command": `+testCommandList("record-cgroup-after-first")+`, "wait": true}]}`)
	logged, err := os.ReadFile(directory + "/logged")
	if err != nil {
		t.Fatal(err)
	}
	if line := blockPassedOver + "confined: first: the first start failed: the launch image never executed the command\n"; !strings.HasPrefix(string(logged), line) || strings.Contains(string(logged), "first: ended") {
		t.Errorf("the init logged %q, which starts with another line than %q", logged, line)
	}
	if cgroup, err := os.ReadFile(directory + "/cgroup"); err != nil || len(cgroup) != 0 {
		t.Errorf("the init left the cgroup of the service: %q %v", cgroup, err)
	}
}

func TestInitOnOneProcessorWaitsForEveryChildAndLogsWhileAFrozenCgroupHoldsALaunchImage(t *testing.T) {
	// The process that the step leaves thaws the cgroup after 15 seconds, so an init that waits for the thaw ends the test too.
	directory := performAsPID1(t, os.Args[0], `{"steps": [{"run_command": `+testCommandList("freeze-cgroup")+`, "disabled_defaults": ["protected_paths"], "capabilities": ["CAP_DAC_OVERRIDE"]}],
		"services": [{"name": "early", "command": `+testCommandList("sleep-and-print", "1", "a line of early")+`},
		{"name": "confined-test-frozen", "command": ["/bin/true"]},
		{"name": "last", "wait": true, "command": `+testCommandList("record-what-the-thaw-left")+`}]}`, "one-processor")
	logged, err := os.ReadFile(directory + "/logged")
	if lines := blockPassedOver + "confined: early: a line of early\nconfined: early: ended with status 0\nconfined: confined-test-frozen: the first start failed: the launch image never executed the command\n"; err != nil || !strings.HasPrefix(string(logged), lines) {
		t.Errorf("the init logged %q %v, which starts with other lines than %q", logged, err, lines)
	}
	if processors, err := os.ReadFile(directory + "/processors"); err != nil || !regexp.MustCompile(`^Cpus_allowed_list:\t\d+\n$`).Match(processors) {
		t.Errorf("PID 1 ran on %q %v, which is other than one processor", processors, err)
	}
	var began, failed float64
	for file, uptime := range map[string]*float64{"began": &began, "failed": &failed} {
		content, _ := os.ReadFile(directory + "/" + file)
		fmt.Sscan(string(content), uptime)
	}
	// verify gives the launch image five seconds and the removal of the cgroup one more.
	if elapsed := failed - began; began == 0 || elapsed < 5 || elapsed > 10 {
		t.Errorf("the service after the frozen one ran %.2f seconds after the step, outside the 5 to 10 seconds of an init that keeps running", elapsed)
	}
	if left, err := os.ReadFile(directory + "/left"); err != nil || len(left) != 0 {
		t.Errorf("the service after the failed start found %q %v, the thaw or the cgroup", left, err)
	}
}

func TestInitFailsAStartWhoseOwnedDirectoryIsASymbolicLink(t *testing.T) {
	// The first service plants the link in a directory that every user writes, the second names the link, and the third reads the directory that the link names.
	directory := performAsPID1(t, os.Args[0], `{"steps": [{"run_command": `+testCommandList("make-owned-directories")+`}], "services": [
		{"name": "first", "disabled_defaults": ["executable_mapping_block"], "command": ["`+os.Args[0]+`", "print-end", "/bin/ln", "-s", "/tmp/confined-test-owned/link-target", "/tmp/confined-test-owned/open/link"], "user_number": 1001, "group_number": 1001, "wait": true},
		{"name": "second", "command": ["/bin/true"], "user_number": 1002, "group_number": 1002, "owned_directories": ["/tmp/confined-test-owned/open/link"]},
		{"name": "third", "command": `+testCommandList("record-link-target")+`, "wait": true}]}`)
	logged, err := os.ReadFile(directory + "/logged")
	if err != nil {
		t.Fatal(err)
	}
	if line := "confined: second: the first start failed: /tmp/confined-test-owned/open/link: not a directory\n"; !strings.Contains(string(logged), line) {
		t.Errorf("the init logged %q, which lacks %q", logged, line)
	}
	if linkTargetOwnerAndMode, err := os.ReadFile(directory + "/link-target"); err != nil || string(linkTargetOwnerAndMode) != "0:700\n" {
		t.Errorf("the directory that the link names has the owner and mode %q %v", linkTargetOwnerAndMode, err)
	}
}

func TestInitCutsALongLineReplacesControlCharactersAndDropsExcessLines(t *testing.T) {
	directory := performAsPID1(t, os.Args[0], `{"services": [
		{"name": "long", "wait": true, "command": `+testCommandList("print-long-line")+`},
		{"name": "forging", "wait": true, "command": `+testCommandList("print-forged-line")+`},
		{"name": "excess", "wait": true, "command": ["/usr/bin/seq", "1", "1000"]},
		{"name": "building", "wait": true, "unlimited_log": true, "command": ["/usr/bin/seq", "1", "100"]},
		{"name": "last", "wait": true, "command": ["/bin/touch", "done"]}]}`)
	logged, err := os.ReadFile(directory + "/logged")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(directory + "/after"); err != nil {
		t.Errorf("the service ended at its line of 70000 bytes: %v", err)
	}
	for _, expected := range []string{
		"confined: long: " + strings.Repeat("0", 256) + "\nconfined: long: dropped 234 lines\nconfined: long: ended with status 0\n",
		"confined: forging: a?confined: failed: forged?[2J\n",
		"confined: excess: 40\nconfined: excess: dropped 960 lines\nconfined: excess: ended with status 0\n",
		"confined: building: 99\nconfined: building: 100\nconfined: building: ended with status 0\n",
	} {
		if !strings.Contains(string(logged), expected) {
			t.Errorf("the init logged %q, which lacks %q", logged, expected)
		}
	}
	if strings.Contains(string(logged), "\nconfined: failed") || len(logged) > 16<<10 {
		t.Errorf("the init logged a forged line or %d bytes", len(logged))
	}
}

func TestInitWritesTheLimitsOfAServiceAndAHelperBeforeEachStarts(t *testing.T) {
	// The first service reads its own limits at its start, and the second reads those of the first one's limiter.
	// The step's process reads the cgroup of PID 1, which no service sees.
	directory := performAsPID1(t, os.Args[0], `{"steps": [{"run_command": `+testCommandList("start-recording-cgroup")+`, "capabilities": ["CAP_SYS_PTRACE", "CAP_DAC_READ_SEARCH"]}], "services": [
		{"name": "limited", "memory_max": "64M", "command": `+testCommandList("record-limits-and-sleep")+`,
			"limited_listen": [{"address": "127.0.0.1:48216", "sources": ["127.0.0.0/8"], "connections_per_minute": 1, "open_connections": 1, "user_number": 2001, "group_number": 2001, "allowed_system_calls": [`+everySystemCall+`]}]},
		{"name": "reading", "wait": true, "command": `+testCommandList("record-helper-limits")+`}]}`)
	if cgroup, err := os.ReadFile(directory + "/init"); err != nil || string(cgroup) != "0::/init\n" {
		t.Errorf("PID 1 runs in the cgroup %q %v", cgroup, err)
	}
	for file, expected := range map[string]string{"service": "67108864\n0\n4096\n", "helper": "268435456\n0\n256\n"} {
		if limits, err := os.ReadFile(directory + "/" + file); err != nil || string(limits) != expected {
			t.Errorf("memory.max, memory.swap.max, and pids.max of the %s read %q %v in place of %q", file, limits, err, expected)
		}
	}
	controllers, err := os.ReadFile(directory + "/controllers")
	for _, controller := range []string{"memory", "pids", "cpu"} {
		if !slices.Contains(strings.Fields(string(controllers)), controller) {
			t.Errorf("cgroup.subtree_control holds %q %v, which lacks %s", controllers, err, controller)
		}
	}
}

// On a machine with swap, the kernel ends the service only where its cgroup's memory.swap.max is 0.
func TestKernelEndsAServiceThatFillsMoreMemoryThanItsMemoryMax(t *testing.T) {
	// The service's cgroup outlives the init and keeps its count of kills, so each run removes it.
	t.Cleanup(func() { os.Remove("/sys/fs/cgroup/filling") })
	directory := performAsPID1(t, os.Args[0], `{"services": [
		{"name": "filling", "memory_max": "32M", "command": ["`+os.Args[0]+`", "fill-memory"]},
		{"name": "last", "wait": true, "command": `+testCommandList("record-oom-kills")+`}]}`)
	logged, err := os.ReadFile(directory + "/logged")
	if err != nil || !strings.HasPrefix(string(logged), blockPassedOver+"confined: filling: ended with status -1\n") {
		t.Errorf("the init logged %q %v", logged, err)
	}
	if events, err := os.ReadFile(directory + "/events"); err != nil || !strings.HasPrefix(string(events), "oom_kill ") || string(events) == "oom_kill 0\n" {
		t.Errorf("memory.events of the service holds %q %v", events, err)
	}
}

func TestEveryProcessInheritsTheDescriptorLimitAndACoreLimitOf0(t *testing.T) {
	directory := performAsPID1(t, os.Args[0], `{"steps": [{"disabled_defaults": ["executable_mapping_block"], "run_command": `+testCommandList("record-descriptor-and-core-limits", "step")+`}], "services": [
		{"name": "first", "disabled_defaults": ["executable_mapping_block"], "wait": true, "command": `+testCommandList("record-descriptor-and-core-limits", "first")+`},
		{"name": "second", "disabled_defaults": ["executable_mapping_block"], "wait": true, "command": `+testCommandList("record-descriptor-and-core-limits", "/tmp/confined-test-limits")+`, "user_number": 1001, "group_number": 1001},
		{"name": "crashing", "command": `+testCommandList("crash")+`},
		{"name": "last", "wait": true, "command": `+testCommandList("record-files")+`}]}`)
	for _, file := range []string{"step", "first", "second"} {
		if printed, err := os.ReadFile(directory + "/" + file); err != nil || string(printed) != "1024\n524288\n0\n0\n" {
			t.Errorf("the limits of %s read %q %v", file, printed, err)
		}
	}
	// The test commands and the crashing service share the init's working directory, where a core pattern that names a file puts its file.
	if files, err := os.ReadFile(directory + "/files"); err != nil || string(files) != "confined.json\nfiles\nfirst\nlogged\nsecond\nstep\nsys\n" {
		t.Errorf("after a service that a SIGSEGV ended, the working directory held %q %v", files, err)
	}
}

func TestLaunchRefusesAPortListWhereItCannotReadWhetherMPTCPIsOn(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("a mount takes user 0")
	}
	for _, maskedPath := range []string{"/proc/sys/net/mptcp", "/proc/sys"} {
		launched := exec.Command(os.Args[0], "test-command", "mask-and-launch", maskedPath)
		launched.SysProcAttr = &syscall.SysProcAttr{Unshareflags: syscall.CLONE_NEWNS}
		output, err := launched.CombinedOutput()
		if expected := "launch: a TCP port list needs net.mptcp.enabled=0, which read \"\" open /proc/sys/net/mptcp/enabled: no such file or directory\n"; err == nil || string(output) != expected {
			t.Errorf("with %s masked, the launch gave %q %v in place of %q", maskedPath, output, err, expected)
		}
	}
}

func TestLaunchedProcessReachesTheListedPathsAlone(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("a new mount namespace takes user 0")
	}
	readDirectory, writeDirectory, other := t.TempDir(), t.TempDir(), t.TempDir()
	for _, directory := range []string{readDirectory, other} {
		if err := os.WriteFile(directory+"/file", []byte("content\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	settings := `{"read_paths": ["` + readDirectory + `", "/etc"], "write_paths": ["` + writeDirectory + `", "/dev/null"], "execute_paths": ["/usr"]}`
	output, err := exec.Command(os.Args[0], "launch", settings, os.Args[0], "test-command", "report-path-access", readDirectory, writeDirectory, other).CombinedOutput()
	if expected := "read\nrefused\nrefused\nwrote\n"; err != nil || string(output) != expected {
		t.Errorf("the launched process printed %q %v in place of %q", output, err, expected)
	}
}

// Landlock governs neither stat nor chmod, so the root of the process alone hides a file and keeps a mode.
func TestProcessWithAPathListHasARootOfThoseListsAlone(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("a new mount namespace takes user 0")
	}
	readDirectory, writeDirectory, other := t.TempDir(), t.TempDir(), t.TempDir()
	for _, file := range []string{readDirectory + "/file", other + "/file", writeDirectory + "/file"} {
		if err := os.WriteFile(file, []byte("content\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	link := t.TempDir() + "/link"
	if err := os.Symlink(readDirectory, link); err != nil {
		t.Fatal(err)
	}
	settings := `{"read_paths": ["` + link + `", "/etc"], "write_paths": ["` + writeDirectory + `", "/dev/null"], "execute_paths": ["/usr"]}`
	output, err := exec.Command(os.Args[0], "launch", settings, os.Args[0], "test-command", "report-path-root", readDirectory, writeDirectory, other, link).CombinedOutput()
	if expected := "content\nabsent\nkept\nchanged\nrefused\n"; err != nil || string(output) != expected {
		t.Errorf("the launched process printed %q %v in place of %q", output, err, expected)
	}
	if status, err := os.Stat(readDirectory + "/file"); err != nil || status.Mode().Perm() != 0o644 {
		t.Errorf("the file of the read path has the mode %v %v", status.Mode(), err)
	}
}

func TestLaunchRefusesAListedPathThroughALinkInADirectoryOfAnotherUser(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("a new mount namespace takes user 0")
	}
	target, directory, shared := t.TempDir(), t.TempDir(), t.TempDir()
	link, ownLink := directory+"/link", shared+"/link"
	for _, path := range []string{link, ownLink} {
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(target+"/below", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(directory, 2001, 2001); err != nil {
		t.Fatal(err)
	}
	// A user makes a link of its own in a directory of user 0 that every user writes, like /tmp.
	if err := os.Lchown(ownLink, 2001, 2001); err != nil {
		t.Fatal(err)
	}
	for listed, expected := range map[string]string{
		`"read_paths": ["` + link + `"]`:           link + " is a symbolic link of user 0 in a directory of user 2001\n",
		`"write_paths": ["` + link + `/below"]`:    link + " is a symbolic link of user 0 in a directory of user 2001\n",
		`"read_paths": ["` + ownLink + `"]`:        ownLink + " is a symbolic link of user 2001 in a directory of user 0\n",
		`"write_paths": ["` + ownLink + `/below"]`: ownLink + " is a symbolic link of user 2001 in a directory of user 0\n",
	} {
		output, err := exec.Command(os.Args[0], "launch", `{`+listed+`, "execute_paths": ["/usr"]}`, os.Args[0], "test-command", "write", target+"/ran", "").CombinedOutput()
		_, statErr := os.Stat(target + "/ran")
		if err == nil || !strings.HasSuffix(string(output), expected) || statErr == nil {
			t.Errorf("under %s the launch printed %q %v, and the command's file gave %v", listed, output, err, statErr)
		}
	}
}

// mount_setattr changes the mounts that exist, so this test mounts below a read path after the launch.
func TestAMountMadeLaterBelowAReadPathStaysOutOfTheRoot(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("a new mount namespace takes user 0")
	}
	command := exec.Command(os.Args[0], "test-command", "chmod-a-later-mount", t.TempDir(), t.TempDir())
	command.SysProcAttr = &syscall.SysProcAttr{Unshareflags: syscall.CLONE_NEWNS}
	output, err := command.CombinedOutput()
	if err != nil || !strings.HasSuffix(string(output), "no such file or directory\n-rw-r--r--\n") {
		t.Errorf("the process and its caller printed %q %v", output, err)
	}
}

func TestAServiceStartsWithAnEmptyPipeAsStandardInput(t *testing.T) {
	directory := performAsPID1(t, os.Args[0], `{"services": [{"name": "input", "wait": true, "command": `+testCommandList("report-standard-input")+`},
		{"name": "last", "wait": true, "command": ["/bin/touch", "done"]}]}`)
	if report, err := os.ReadFile(directory + "/standard-input"); err != nil || string(report) != "true 0\n" {
		t.Errorf("the service reported %q %v", report, err)
	}
}

func TestLaunchedProcessMakesTheListedSocketsAlone(t *testing.T) {
	// The second settings hold no call list, so the filter holds the socket rule alone.
	for _, list := range []string{`"allowed_system_calls": [` + everySystemCall + `], `, ""} {
		output, err := exec.Command(os.Args[0], "launch", `{`+list+`"allowed_sockets": ["unix", "tcp4"]}`, os.Args[0], "sockets").CombinedOutput()
		if expected := "<nil>\n<nil>\noperation not permitted\noperation not permitted\n"; err != nil || string(output) != expected {
			t.Errorf("the launched process printed %q %v in place of %q", output, err, expected)
		}
	}
}

func TestLaunchedProcessReachesTheListedUDPPortsAlone(t *testing.T) {
	settings := `{"connect_udp_ports": [53], "bind_udp_ports": [0]}`
	output, err := exec.Command(os.Args[0], "launch", settings, os.Args[0], "datagrams").CombinedOutput()
	if expected := "false true\ntrue false\ntrue false\n"; err != nil || string(output) != expected {
		t.Errorf("the launched process printed %q %v in place of %q", output, err, expected)
	}
}

// A process as user 0 holds CAP_SYS_PTRACE, and /proc still hides each process outside its domain.
func TestServiceSeesTheProcessesOfItsOwnDomainAlone(t *testing.T) {
	directory := performAsPID1(t, os.Args[0], `{"services": [
		{"name": "other", "command": ["/bin/sleep", "30"]},
		{"name": "lists", "wait": true, "command": `+testCommandList("count-sleeps")+`},
		{"name": "last", "wait": true, "command": ["/bin/touch", "done"]}]}`)
	if seen, err := os.ReadFile(directory + "/seen"); err != nil || string(seen) != "0\n" {
		t.Errorf("the service saw %q %v of the sleep of another service and of PID 1", seen, err)
	}
}

func TestLaunchedProcessSignalsAndReachesAbstractSocketsInItsOwnDomainAlone(t *testing.T) {
	// The harness shares the network namespace of the test, which holds the socket outside the domain.
	suffix := strconv.Itoa(os.Getpid())
	outside, err := net.Listen("unix", "@confined-test-outside-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	defer outside.Close()
	// The service without a setting runs as user 0 in a domain, and the kernel still refuses
	// it. The last service names its program without a slash.
	directory := performAsPID1(t, os.Args[0], `{"services": [
		{"name": "other", "disabled_defaults": ["executable_mapping_block"], "command": `+testCommandList("record-process-number-and-sleep")+`},
		{"name": "filtered", "disabled_defaults": ["executable_mapping_block"], "wait": true, "command": ["`+os.Args[0]+`", "signals-and-abstract-sockets", "filtered", "`+suffix+`"], "allowed_system_calls": [`+everySystemCall+`]},
		{"name": "without-a-setting", "disabled_defaults": ["executable_mapping_block"], "wait": true, "command": ["`+os.Args[0]+`", "signals-and-abstract-sockets", "without-a-setting", "`+suffix+`"]},
		{"name": "outside", "wait": true, "command": ["readlink", "/proc/1/ns/mnt"], "outside_domains": true, "capabilities": ["CAP_SYS_PTRACE"]},
		{"name": "last", "wait": true, "command": ["touch", "done"]}]}`)
	for service, noNewPrivileges := range map[string]string{"filtered": "1", "without-a-setting": "0"} {
		expected := "a signal to its child: <nil>\na signal to PID 1: operation not permitted\na signal to another service: operation not permitted\na connection to its own abstract socket: <nil>\n" +
			"a connection to an abstract socket of another process: dial unix @confined-test-outside-" + suffix + ": connect: operation not permitted\nthe environment of PID 1: open /proc/1/environ: operation not permitted\nNoNewPrivs:\t" + noNewPrivileges + "\n"
		if written, err := os.ReadFile(directory + "/" + service); err != nil || string(written) != expected {
			t.Errorf("the service %s wrote %q %v in place of %q", service, written, err, expected)
		}
	}
}

func TestFilterRefusesNamespaceAndTerminalInputCallsThatItsListNames(t *testing.T) {
	directory := performAsPID1(t, os.Args[0], `{"services": [
		{"name": "filtered", "disabled_defaults": ["executable_mapping_block"], "wait": true, "command": ["`+os.Args[0]+`", "namespace-and-terminal-calls", "filtered"], "allowed_system_calls": [`+everySystemCall+`]},
		{"name": "last", "wait": true, "command": ["/bin/touch", "done"]}]}`)
	expected := "unshare with CLONE_NEWNET: operation not permitted\nunshare with CLONE_FS: <nil>\nsetns: operation not permitted\nclone3: function not implemented\n" +
		"ioctl with TIOCSTI: operation not permitted\nioctl with TCGETS: inappropriate ioctl for device\na child process: <nil>\n"
	if errors, err := os.ReadFile(directory + "/filtered"); err != nil || string(errors) != expected {
		t.Errorf("the filtered process wrote %q %v in place of %q", errors, err, expected)
	}
}

func TestEachServiceAndHelperRunsInAnInterprocessCommunicationNamespaceOfItsOwn(t *testing.T) {
	directory := performAsPID1(t, os.Args[0], `{"steps": [{"run_command": `+testCommandList("record-namespace-and-start-recording")+`, "capabilities": ["CAP_SYS_PTRACE", "CAP_DAC_READ_SEARCH"]}], "services": [
		{"name": "first", "command": `+testCommandList("read-link-and-sleep", "/proc/self/ns/ipc", "first", "30")+`,
			"limited_listen": [{"address": "127.0.0.1:48217", "sources": ["127.0.0.0/8"], "connections_per_minute": 1, "open_connections": 1, "user_number": 2001, "group_number": 2001, "allowed_system_calls": [`+everySystemCall+`]}]},
		{"name": "second", "wait": true, "command": `+testCommandList("read-link", "/proc/self/ns/ipc", "second")+`}]}`)
	namespaces := map[string]bool{}
	for _, file := range []string{"step", "first", "second", "helper"} {
		namespace, err := os.ReadFile(directory + "/" + file)
		if err != nil || !strings.HasPrefix(string(namespace), "ipc:[") {
			t.Errorf("the interprocess communication namespace of %s read %q %v", file, namespace, err)
		}
		namespaces[string(namespace)] = true
	}
	if len(namespaces) != 4 {
		t.Errorf("the step, two services, and a helper run in %d interprocess communication namespaces: %v", len(namespaces), namespaces)
	}
}

func TestInitLogsAStepThatRunsWithoutTheMetadataBlockForWantOfCgroup2(t *testing.T) {
	directory := performAsPID1(t, os.Args[0], `{"steps": [{"mount": {"source": "tmpfs", "target": "/sys/fs/cgroup", "filesystem": "tmpfs"}},
		{"run_command": ["/bin/true"], "disabled_defaults": ["metadata_block"]}, {"run_command": ["/bin/touch", "done"]}]}`)
	logged, err := os.ReadFile(directory + "/logged")
	// The second step disables the block, so the init logs a line for the third alone.
	if err != nil || !strings.HasPrefix(string(logged), "confined: metadata block: passed over for step 2, because /sys/fs/cgroup holds no cgroup2\n") || strings.Count(string(logged), "metadata block") != 1 {
		t.Errorf("the init logged %q %v", logged, err)
	}
}

func TestInitWritesTheKernelSettingsBeforeTheFirstCommandAndLocksModulesAfterTheLast(t *testing.T) {
	// The step reads the core pattern that the init wrote and leaves a pattern and a kernel.modprobe that name commands.
	directory := performAsPID1(t, os.Args[0], `{"steps": [{"run_command": `+testCommandList("record-settings-and-replace-core-pattern")+`, "disabled_defaults": ["protected_paths"]}], "services": [
		{"name": "first", "wait": true, "command": `+testCommandList("record-settings-at-service")+`}]}`)
	for file, expected := range map[string]string{
		"at-step": "0", "modules-at-step": "", "modules-at-service": "1", "core-pattern-at-step": "core", "core-pattern-at-service": "core",
		"sys/fs/protected_symlinks": "1", "sys/fs/protected_hardlinks": "1", "sys/fs/protected_fifos": "2", "sys/fs/protected_regular": "2", "sys/fs/suid_dumpable": "0",
		"sys/kernel/kptr_restrict": "2", "sys/kernel/dmesg_restrict": "1", "sys/kernel/perf_event_paranoid": "3", "sys/kernel/kexec_load_disabled": "1", "sys/kernel/sysrq": "0",
		"sys/kernel/unprivileged_bpf_disabled": "1", "sys/kernel/yama/ptrace_scope": "2", "sys/kernel/io_uring_disabled": "2", "sys/kernel/modules_disabled": "1",
		"sys/kernel/modprobe":          "\n",
		"sys/user/max_user_namespaces": "0", "sys/dev/tty/ldisc_autoload": "0", "sys/dev/tty/legacy_tiocsti": "0", "sys/vm/unprivileged_userfaultfd": "0", "sys/vm/mmap_rnd_bits": "33",
		"sys/net/core/bpf_jit_harden": "2", "sys/net/mptcp/enabled": "0", "sys/net/ipv4/ip_forward": "0", "sys/net/ipv4/tcp_rfc1337": "1",
		"sys/net/ipv4/conf/all/accept_redirects": "0", "sys/net/ipv4/conf/default/accept_redirects": "0", "sys/net/ipv4/conf/all/send_redirects": "0", "sys/net/ipv4/conf/default/send_redirects": "0",
		"sys/net/ipv4/conf/all/accept_source_route": "0", "sys/net/ipv4/conf/default/accept_source_route": "0",
		"sys/net/ipv6/conf/all/accept_redirects": "0", "sys/net/ipv6/conf/default/accept_redirects": "0", "sys/net/ipv6/conf/all/accept_source_route": "0", "sys/net/ipv6/conf/default/accept_source_route": "0",
	} {
		if content, err := os.ReadFile(directory + "/" + file); err != nil || string(content) != expected {
			t.Errorf("%s reads %q %v in place of %q", file, content, err, expected)
		}
	}
}

func TestWriteKernelSettingsFailsOnAnAbsentSettingThatEveryBuildHolds(t *testing.T) {
	if err := writeKernelSettings([]kernelSetting{{name: "net.mptcp.absent", value: "1"}}); err == nil || err.Error() != "writing 1 to net.mptcp.absent: open /proc/sys/net/mptcp/absent: no such file or directory" {
		t.Errorf("an absent setting without a build option gave %v", err)
	}
}

const withoutTheLockOnModules = `{"steps": [{"run_command": ["/bin/rm", "/proc/sys/kernel/modules_disabled"], "disabled_defaults": ["protected_paths"]}], "services": [{"name": "first", "wait": true, "command": ["/bin/touch", "done"]}]}`

func TestInitPassesOverAnAbsentKernelSettingOfABuildOption(t *testing.T) {
	directory := performAsPID1(t, os.Args[0], withoutTheLockOnModules, "test-command", "answering", strconv.Itoa(syscall.SYS_INIT_MODULE), "38", os.Args[0])
	logged, err := os.ReadFile(directory + "/logged")
	if err != nil || !strings.HasPrefix(string(logged), "confined: kernel settings: passed over kernel.modules_disabled, which is absent, as in a kernel without CONFIG_MODULES\n") {
		t.Errorf("the init logged %q %v", logged, err)
	}
}

func TestInitFailsWithoutTheLockOnModulesOfAKernelThatLoadsModules(t *testing.T) {
	const failure = "confined: failed: kernel.modules_disabled is absent, and the kernel loads modules\n"
	whileRunning = func(directory string) {
		if logged, _ := os.ReadFile(directory + "/logged"); strings.HasSuffix(string(logged), failure) {
			os.WriteFile(directory+"/done", nil, 0o644)
		}
	}
	t.Cleanup(func() { whileRunning = nil })
	directory := performAsPID1(t, os.Args[0], withoutTheLockOnModules, "test-command", "answering", strconv.Itoa(syscall.SYS_INIT_MODULE), "1", os.Args[0])
	if logged, err := os.ReadFile(directory + "/logged"); err != nil || !strings.HasSuffix(string(logged), failure) {
		t.Errorf("the init logged %q %v", logged, err)
	}
}

// A user namespace at its limit of network namespaces answers unshare with error 28, "no space left on device".
func TestInitKeepsItsStandardInputWhereAPrivateNetworkNamespaceFails(t *testing.T) {
	var input string
	var err error
	whileRunning = func(directory string) {
		if logged, _ := os.ReadFile(directory + "/logged"); strings.Contains(string(logged), "private network namespace: no space left on device\n") {
			input, err = os.Readlink("/proc/" + strconv.Itoa(initProcessNumber) + "/fd/0")
			os.WriteFile(directory+"/done", nil, 0o644)
		}
	}
	t.Cleanup(func() { whileRunning = nil })
	performAsPID1(t, os.Args[0], `{"services": [{"name": "isolated", "command": ["/bin/sleep", "60"], "private_network_namespace": {}}]}`,
		"test-command", "answering", strconv.Itoa(syscall.SYS_UNSHARE), "28", os.Args[0])
	if err != nil || input != os.DevNull {
		t.Errorf("descriptor 0 of the init is %q %v", input, err)
	}
}

func TestSubreaperOpensNoFileNoSocketAndNoIoctl(t *testing.T) {
	own, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	commands := t.TempDir()
	for _, command := range []string{"init", "subreaper"} {
		if err := os.WriteFile(commands+"/"+command, own, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// The subreaper's user reaches the stand-in through both temporary directories.
	for _, reached := range []string{commands, filepath.Dir(commands)} {
		if err := os.Chmod(reached, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	directory := performAsPID1(t, commands+"/init", `{"services": [{"name": "first", "command": `+testCommandList("await-subreaper-line")+`}],
		"drop_privileges": {"user_number": 990, "group_number": 990}}`)
	logged, err := os.ReadFile(directory + "/logged")
	if err != nil || string(logged) != blockPassedOver+"confined: services: all started\nin the subreaper's place: open /etc/confined.json: permission denied, dial tcp 127.0.0.1:1: socket: operation not permitted, dial udp 127.0.0.1:1: socket: operation not permitted, dial unix /run/absent: socket: operation not permitted, operation not permitted\nin the subreaper's place, flags 1 0\n" {
		t.Errorf("the init logged %q %v", logged, err)
	}
}

// A service holds its listed capabilities alone, as user 0 and as another user, and each line of its
// arguments file reaches the command as one argument. 0x1400 is CAP_NET_BIND_SERVICE and CAP_NET_ADMIN.
func TestServiceTakesItsCapabilitiesAndItsArgumentsFile(t *testing.T) {
	for name, userAndGroupFragment := range map[string]string{"user 0": "", "another user": `"user_number": 1001, "group_number": 1001, "owned_directories": ["OUT"],`} {
		t.Run(name, func(t *testing.T) {
			out, err := os.MkdirTemp("/tmp", "confined-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.RemoveAll(out) })
			if err := os.WriteFile(out+"/arguments", []byte("two words\n\n$(last)\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			directory := performAsPID1(t, os.Args[0], `{"steps": [{"run_command": ["/bin/true"]}], "services": [
				{"name": "confined-test-capabilities", "command": `+testCommandList("report", out, "first")+`, "arguments_file": "`+out+`/arguments", "wait": true,
					`+strings.ReplaceAll(userAndGroupFragment, "OUT", out)+` "capabilities": ["CAP_NET_BIND_SERVICE", "CAP_NET_ADMIN"]},
				{"name": "confined-test-done", "command": ["/bin/touch", "done"]}]}`)
			written, err := os.ReadFile(out + "/report")
			if err != nil {
				logged, _ := os.ReadFile(directory + "/logged")
				t.Fatalf("%v, and the init logged %q", err, logged)
			}
			const capabilitySetText = "0000000000001400\n"
			expected := "CapInh:\t" + capabilitySetText + "CapPrm:\t" + capabilitySetText + "CapEff:\t" + capabilitySetText + "CapBnd:\t" + capabilitySetText + "CapAmb:\t" + capabilitySetText +
				"NoNewPrivs:\t1\n[first]\n[two words]\n[]\n[$(last)]\n"
			if string(written) != expected {
				t.Errorf("the service reported %q", written)
			}
		})
	}
}
