package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// testCommandList returns the JSON list of a command that runs the test binary's test command of the name, for a
// configuration's "command" or "run_command".
func testCommandList(name string, arguments ...string) string {
	encoded, err := json.Marshal(append([]string{os.Args[0], "test-command", name}, arguments...))
	if err != nil {
		panic(err)
	}
	return string(encoded)
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// read returns nothing for a file that the process cannot read. The test reads what a test command copies, so a
// missing file shows there.
func read(path string) []byte {
	content, _ := os.ReadFile(path)
	return content
}

func write(path, content string) {
	must(os.WriteFile(path, []byte(content), 0o644))
}

func touch(path string) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o666)
	must(err)
	must(file.Close())
}

func await(condition func() bool) {
	for !condition() {
		time.Sleep(10 * time.Millisecond)
	}
}

func seconds(text string) time.Duration {
	number, err := strconv.ParseFloat(text, 64)
	must(err)
	return time.Duration(number * float64(time.Second))
}

// The command holds neither output of its caller and goes on after the caller ends.
func startDetachedTestCommand(outputFile, name string, arguments ...string) {
	output, err := os.Create(outputFile)
	must(err)
	command := exec.Command(os.Args[0], append([]string{"test-command", name}, arguments...)...)
	command.Stdout, command.Stderr = output, output
	must(command.Start())
}

// The test command of runAfterFile runs outside every service's Landlock domain, so it reads the files under /proc
// of each process. It makes done once it has finished.
func runAfterFile(file, name string, arguments ...string) {
	startDetachedTestCommand("background-output", "after-file", append([]string{file, name}, arguments...)...)
}

func processesNamed(name string) (directories []string) {
	all, err := filepath.Glob("/proc/[0-9]*")
	must(err)
	for _, directory := range all {
		if string(read(directory+"/comm")) == name+"\n" {
			directories = append(directories, directory)
		}
	}
	return directories
}

// descriptorTargets returns a line "<number> -> <target>" for each descriptor of PID 1.
func descriptorTargets() (lines []string) {
	entries, err := os.ReadDir("/proc/1/fd")
	must(err)
	for _, entry := range entries {
		if target, err := os.Readlink("/proc/1/fd/" + entry.Name()); err == nil {
			lines = append(lines, " "+entry.Name()+" -> "+target)
		}
	}
	return lines
}

func countContaining(lines []string, part string) string {
	count := 0
	for _, line := range lines {
		if strings.Contains(line, part) {
			count++
		}
	}
	return strconv.Itoa(count) + "\n"
}

func linesContaining(content []byte, part string) string {
	var kept strings.Builder
	for line := range strings.Lines(string(content)) {
		if strings.Contains(line, part) {
			kept.WriteString(line)
		}
	}
	return kept.String()
}

var testCommands map[string]func(arguments []string)

// The map is built in init because the test commands name each other through startDetachedTestCommand.
func init() {
	testCommands = map[string]func(arguments []string){
		// system-calls makes each call that an argument states and prints its error. A call is a number and up to three
		// arguments.
		"system-calls": func(arguments []string) {
			for _, argument := range arguments {
				var words [4]uintptr
				for index, field := range strings.Split(argument, ",") {
					word, err := strconv.ParseUint(field, 0, 64)
					must(err)
					words[index] = uintptr(word)
				}
				_, _, errno := syscall.RawSyscall(words[0], words[1], words[2], words[3])
				fmt.Println(int(errno))
			}
		},
		// set-up-machine gives the test binary the namespaces' root of a machine and then becomes the binary that its
		// first argument names, under an environment as a kernel command line can give.
		"set-up-machine": func(arguments []string) {
			syscall.Umask(0)
			mount := func(source, target, filesystem string, flags uintptr) {
				must(syscall.Mount(source, target, filesystem, flags, ""))
			}
			mount("tmpfs", "/etc", "tmpfs", 0)
			write("/etc/confined.json", string(read("confined.json")))
			mount("proc", "/proc", "proc", 0)
			mount("sys", "/proc/sys", "", syscall.MS_BIND)
			touch("/etc/null")
			mount("/dev/null", "/etc/null", "", syscall.MS_BIND)
			mount("tmpfs", "/dev", "tmpfs", 0)
			touch("/dev/null")
			mount("/etc/null", "/dev/null", "", syscall.MS_BIND)
			environment := slices.DeleteFunc(os.Environ(), func(variable string) bool {
				name, _, _ := strings.Cut(variable, "=")
				return slices.Contains([]string{"GODEBUG", "CONFINED_STEP", "LD_PRELOAD", "PATH"}, name)
			})
			must(syscall.Exec(arguments[0], arguments, append(environment, "GODEBUG=gctrace=1", "CONFINED_STEP=1", "LD_PRELOAD=/hostile.so", "PATH=/hostile")))
		},
		"write": func(arguments []string) { write(arguments[0], arguments[1]) },
		// memory writes to the file the process's flags and the kernel's answer to each request.
		"memory": func(arguments []string) {
			write(arguments[0], mdweFlags()+"\n"+executableMemory())
		},
		// under-inherited-flag sets the flag as an outer parent does, which keeps it for its children.
		"under-inherited-flag": func(arguments []string) {
			runtime.LockOSThread()
			if errno := setMDWE(refuseExecGain); errno != 0 {
				must(errno)
			}
			must(syscall.Exec(arguments[0], arguments, os.Environ()))
		},
		// refusing-the-flag runs its arguments under a filter that fails PR_SET_MDWE, as an older kernel does.
		"refusing-the-flag": func(arguments []string) {
			runtime.LockOSThread()
			// Offset 0 of the filter's data holds the call's number and offset 16 its first argument.
			load, jumpEqual, answer := uint16(0x20), uint16(0x15), uint16(0x06)
			filter := []syscall.SockFilter{{Code: load}, {Code: jumpEqual, Jf: 3, K: syscall.SYS_PRCTL}, {Code: load, K: 16},
				{Code: jumpEqual, Jf: 1, K: prSetMDWE}, {Code: answer, K: 0x00050000 | uint32(syscall.EINVAL)}, {Code: answer, K: 0x7fff0000}}
			// A user without CAP_SYS_ADMIN installs a filter only under no-new-privileges.
			if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, 38, 1, 0); errno != 0 {
				must(errno)
			}
			_, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, 22, 2, uintptr(unsafe.Pointer(&syscall.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]})))
			if errno != 0 {
				must(errno)
			}
			must(syscall.Exec(arguments[0], arguments, os.Environ()))
		},
		// under-1000-open-files runs its arguments under that soft limit, which Go leaves to a command once set.
		"under-1000-open-files": func(arguments []string) {
			var limit syscall.Rlimit
			must(syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit))
			limit.Cur = 1000
			must(syscall.Setrlimit(syscall.RLIMIT_NOFILE, &limit))
			must(syscall.Exec(arguments[0], arguments, os.Environ()))
		},
		// answering runs its later arguments under a filter that fails the call of its first number with the error
		// of its second. A kernel without CONFIG_MODULES answers init_module with 38, and one whose lock on modules
		// is set with 1.
		"answering": func(arguments []string) {
			runtime.LockOSThread()
			call, err := strconv.Atoi(arguments[0])
			must(err)
			number, err := strconv.Atoi(arguments[1])
			must(err)
			must(installFilter([]syscall.SockFilter{{Code: loadWord}, {Code: jumpEqual, Jf: 1, K: uint32(call)},
				{Code: returnValue, K: failWith | uint32(number)}, allow}))
			must(syscall.Exec(arguments[2], arguments[2:], os.Environ()))
		},
		// make-new-root gives the directory the test binary as a new init and the targets of the moved mounts.
		"make-new-root": func(arguments []string) {
			for _, directory := range []string{"/proc", "/sys", "/dev", "/run"} {
				must(os.Mkdir(arguments[0]+directory, 0o755))
			}
			own, err := os.ReadFile("/proc/self/exe")
			must(err)
			must(os.WriteFile(arguments[0]+"/confined-test-new-init", own, 0o755))
		},
		"append": func(arguments []string) {
			file, err := os.OpenFile(arguments[0], os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o666)
			must(err)
			_, err = io.WriteString(file, arguments[1])
			must(err)
		},
		// copy writes to its first argument the content of the files that the others name, in order.
		"copy": func(arguments []string) {
			var content []byte
			for _, source := range arguments[1:] {
				content = append(content, read(source)...)
			}
			write(arguments[0], string(content))
		},
		"fill-disk": func(arguments []string) {
			file, err := os.Create(arguments[0] + "/fill")
			must(err)
			for range 4 {
				if _, err = file.Write(make([]byte, 1<<20)); err != nil {
					fmt.Println(err)
					return
				}
			}
			fmt.Println("wrote 4 MiB")
		},
		"fill-inodes": func(arguments []string) {
			for number := range 100 {
				file, err := os.Create(arguments[0] + "/" + strconv.Itoa(number))
				if err != nil {
					fmt.Println(err)
					return
				}
				file.Close()
			}
			fmt.Println("made 100 files")
		},
		"copy-and-touch": func(arguments []string) {
			write(arguments[1], string(read(arguments[0])))
			touch(arguments[2])
		},
		"read-link": func(arguments []string) {
			target, err := os.Readlink(arguments[0])
			must(err)
			write(arguments[1], target+"\n")
		},
		"read-link-and-sleep": func(arguments []string) {
			target, err := os.Readlink(arguments[0])
			must(err)
			write(arguments[1], target+"\n")
			time.Sleep(seconds(arguments[2]))
		},
		// The command makes its last argument's file once the init's log holds the count of lines with the text.
		"touch-after-lines": func(arguments []string) {
			count, err := strconv.Atoi(arguments[0])
			must(err)
			await(func() bool { return strings.Count(string(read("logged")), arguments[1]) >= count })
			touch(arguments[2])
		},
		"sleep-and-touch": func(arguments []string) {
			time.Sleep(seconds(arguments[0]))
			touch(arguments[1])
		},
		"sleep-and-print": func(arguments []string) {
			time.Sleep(seconds(arguments[0]))
			fmt.Println(arguments[1])
		},
		"touch-and-sleep": func(arguments []string) {
			touch(arguments[0])
			time.Sleep(seconds(arguments[1]))
		},
		"print-at-sigterm": func(arguments []string) {
			terminated := make(chan os.Signal, 1)
			signal.Notify(terminated, syscall.SIGTERM)
			touch(arguments[0])
			<-terminated
			for line := 1; line <= 2000; line++ {
				fmt.Println(line)
			}
		},
		"leave-output-in-the-passed-socket": func(arguments []string) {
			// The connection stays unaccepted in the listening socket, which the init holds too, with the descriptor in it.
			address, err := syscall.Getsockname(3)
			must(err)
			connection, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
			must(err)
			must(syscall.Connect(connection, address))
			must(syscall.Sendmsg(connection, []byte{0}, syscall.UnixRights(1), nil, 0))
			touch(arguments[0])
			time.Sleep(time.Minute)
		},
		"ignore-sigterm-and-sleep": func(arguments []string) {
			signal.Ignore(syscall.SIGTERM)
			touch(arguments[0])
			time.Sleep(time.Minute)
		},
		"after-file": func(arguments []string) {
			await(func() bool {
				_, err := os.Stat(arguments[0])
				return err == nil
			})
			testCommands[arguments[1]](arguments[2:])
			touch("done")
		},
		"record-group-and-environment": func([]string) {
			write("group", linesContaining(read("/proc/1/status"), "Gid:"))
			write("environment", string(read("/proc/1/environ")))
			touch("done")
		},
		"write-defaults-report": func(arguments []string) { write(arguments[0], defaultsReport()) },
		"make-test-devices":     func([]string) { makeTestDevices() },
		"connect": func(arguments []string) {
			connection, err := net.DialTimeout("tcp4", arguments[0], time.Second)
			if err == nil {
				connection.Close()
			}
			fmt.Println("connected", err == nil)
		},
		// A Unix socket takes the options of SOL_SOCKET alone, so the kernel answers "operation not supported" where the filter lets the call through.
		"set-packet-bypass": func([]string) {
			socket, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
			must(err)
			fmt.Println(syscall.SetsockoptInt(socket, 263, 20, 1))
		},
		"send-from-the-passed-and-a-new-socket": func(arguments []string) {
			address, err := net.ResolveUDPAddr("udp4", arguments[0])
			must(err)
			destination := &syscall.SockaddrInet4{Port: address.Port, Addr: [4]byte(address.IP.To4())}
			fmt.Println("the passed socket sent:", syscall.Sendto(3, []byte("passed"), 0, destination))
			socket, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
			must(err)
			fmt.Println("a new socket sent:", syscall.Sendto(socket, []byte("new"), 0, destination))
		},
		// The sleep holds the output of its caller open after the caller ends.
		"leave-sleep": func([]string) {
			command := exec.Command("/usr/bin/sleep", "300")
			command.Stdout, command.Stderr = os.Stdout, os.Stderr
			must(command.Start())
		},
		// leave-sleep-and-report-the-last leaves a sleep of the test binary, which maps no library. Its next run
		// reports the kernel's answer to a signal for that sleep, because a service's /proc shows its own processes alone.
		"leave-sleep-and-report-the-last": func([]string) {
			if last, err := strconv.Atoi(string(read("left"))); err == nil {
				write("signal-to-the-last", fmt.Sprint(syscall.Kill(last, 0)))
				touch("done")
				time.Sleep(time.Minute)
			}
			command := exec.Command(os.Args[0], "test-command", "touch-and-sleep", "sleeps", "300")
			must(command.Start())
			await(func() bool {
				_, err := os.Stat("sleeps")
				return err == nil
			})
			write("left", strconv.Itoa(command.Process.Pid))
		},
		"record-environment-and-start-recording": func([]string) {
			write("step", string(read("/proc/self/environ")))
			runAfterFile("service", "record-helper-environments")
		},
		"record-helper-environments": func([]string) {
			await(func() bool { return string(read("/proc/1/comm")) == "subreaper\n" })
			// The kernel renames the process before its new environment is readable.
			var environment []byte
			await(func() bool {
				environment = read("/proc/1/environ")
				return len(environment) > 0
			})
			write("subreaper", string(environment))
			for _, process := range processesNamed("connection-limi") {
				write("helper", string(read(process+"/environ")))
			}
		},
		"record-environment-and-sleep": func([]string) {
			write("service", string(read("/proc/self/environ")))
			time.Sleep(time.Minute)
		},
		"start-recording-descriptors": func([]string) { runAfterFile("ran-twice", "record-descriptors") },
		"record-descriptors": func([]string) {
			write("descriptors", strings.Join(descriptorTargets(), "\n")+"\n")
		},
		"touch-on-second-run": func([]string) {
			if _, err := os.Stat("ran"); err == nil {
				touch("ran-twice")
			}
			touch("ran")
		},
		// The fifth run outlasts the longest pause and the sixth ends the test.
		"record-run": func([]string) {
			testCommands["append"]([]string{"runs", strconv.FormatInt(time.Now().Unix(), 10) + "\n"})
			switch strings.Count(string(read("runs")), "\n") {
			case 5:
				time.Sleep(8500 * time.Millisecond)
			case 6:
				touch("done")
				time.Sleep(time.Minute)
			}
			os.Exit(1)
		},
		"write-pauses-and-record-limiters": func([]string) {
			write("restart-pauses", "1 4\n")
			runAfterFile("started", "record-limiters")
		},
		"record-limiters": func([]string) {
			write("limiters", strings.Repeat("\n", len(processesNamed("connection-limi"))))
			entries, err := os.ReadDir("/sys/fs/cgroup")
			must(err)
			var names []string
			for _, entry := range entries {
				names = append(names, entry.Name())
			}
			write("cgroups", countContaining(names, "confined-test-limiter"))
			write("sockets", countContaining(descriptorTargets(), "socket:"))
			write("pipes", countContaining(descriptorTargets(), "pipe:"))
		},
		"move-and-touch": func(arguments []string) {
			content, err := os.ReadFile(arguments[0])
			must(err)
			write(arguments[1], string(content))
			must(os.Remove(arguments[0]))
			touch(arguments[2])
		},
		"record-cgroup-after-first": func([]string) {
			time.Sleep(time.Second)
			listed := ""
			if _, err := os.Stat("/sys/fs/cgroup/first"); err == nil {
				listed = "/sys/fs/cgroup/first\n"
			}
			write("cgroup", listed)
			touch("done")
		},
		"freeze-cgroup": func([]string) {
			must(os.Mkdir("/sys/fs/cgroup/confined-test-frozen", 0o777))
			write("/sys/fs/cgroup/confined-test-frozen/cgroup.freeze", "1\n")
			write("began", string(read("/proc/uptime")))
			write("processors", linesContaining(read("/proc/1/status"), "Cpus_allowed_list"))
			startDetachedTestCommand("thaw", "thaw-cgroup")
		},
		"thaw-cgroup": func([]string) {
			time.Sleep(15 * time.Second)
			touch("thawed")
			write("/sys/fs/cgroup/confined-test-frozen/cgroup.freeze", "0\n")
		},
		"record-what-the-thaw-left": func([]string) {
			write("failed", string(read("/proc/uptime")))
			left := ""
			for _, path := range []string{"thawed", "/sys/fs/cgroup/confined-test-frozen"} {
				if _, err := os.Stat(path); err == nil {
					left += path + "\n"
				}
			}
			write("left", left)
			touch("done")
		},
		"make-owned-directories": func([]string) {
			must(os.RemoveAll("/tmp/confined-test-owned"))
			must(os.MkdirAll("/tmp/confined-test-owned/link-target", 0o700))
			must(os.Mkdir("/tmp/confined-test-owned/open", 0o777))
			must(os.Chmod("/tmp/confined-test-owned/open", 0o777))
			must(os.Chmod("/tmp/confined-test-owned", 0o711))
		},
		"record-link-target": func([]string) {
			var status syscall.Stat_t
			must(syscall.Stat("/tmp/confined-test-owned/link-target", &status))
			write("link-target", fmt.Sprintf("%d:%o\n", status.Uid, status.Mode&0o7777))
			must(os.RemoveAll("/tmp/confined-test-owned"))
			touch("done")
		},
		"print-long-line": func([]string) {
			fmt.Println(strings.Repeat("0", 70000))
			write("after", "after the long line\n")
		},
		"print-forged-line":      func([]string) { fmt.Print("a\rconfined: failed: forged\x1b[2J\n") },
		"start-recording-cgroup": func([]string) { runAfterFile("read", "copy", "init", "/proc/1/cgroup") },
		"record-limits-and-sleep": func([]string) {
			testCommands["copy"]([]string{"service", "/sys/fs/cgroup/limited/memory.max", "/sys/fs/cgroup/limited/memory.swap.max", "/sys/fs/cgroup/limited/pids.max"})
			time.Sleep(30 * time.Second)
		},
		"record-helper-limits": func([]string) {
			testCommands["copy"]([]string{"helper", "/sys/fs/cgroup/limited-limiter-0/memory.max", "/sys/fs/cgroup/limited-limiter-0/memory.swap.max", "/sys/fs/cgroup/limited-limiter-0/pids.max"})
			testCommands["copy-and-touch"]([]string{"/sys/fs/cgroup/cgroup.subtree_control", "controllers", "read"})
		},
		"record-oom-kills": func([]string) {
			await(func() bool { return strings.Contains(string(read("logged")), "filling:") })
			write("events", linesContaining(read("/sys/fs/cgroup/filling/memory.events"), "oom_kill"))
			touch("done")
		},
		// The Go runtime raises the soft descriptor limit of its own process, and os/exec gives a child the limit
		// that the process started with, so cat reads the inherited limits.
		"record-descriptor-and-core-limits": func(arguments []string) {
			limits, err := exec.Command("/usr/bin/cat", "/proc/self/limits").Output()
			must(err)
			var values strings.Builder
			for _, name := range []string{"Max open files", "Max core file size"} {
				fields := strings.Fields(strings.TrimPrefix(linesContaining(limits, name), name))
				values.WriteString(fields[0] + "\n" + fields[1] + "\n")
			}
			write(arguments[0], values.String())
		},
		// crash ends by SIGSEGV under the kernel's default action, which writes a core file where the limit allows one.
		// The Go runtime handles the signal, so this command restores the default first.
		"crash": func([]string) {
			var defaultAction [4]uint64
			_, _, errno := syscall.RawSyscall6(syscall.SYS_RT_SIGACTION, uintptr(syscall.SIGSEGV), uintptr(unsafe.Pointer(&defaultAction)), 0, 8, 0, 0)
			if errno != 0 {
				must(errno)
			}
			must(syscall.Kill(os.Getpid(), syscall.SIGSEGV))
			time.Sleep(time.Minute)
		},
		"record-files": func([]string) {
			content, err := os.ReadFile("/tmp/confined-test-limits")
			must(err)
			write("second", string(content))
			must(os.Remove("/tmp/confined-test-limits"))
			await(func() bool { return strings.Contains(string(read("logged")), "crashing:") })
			touch("files")
			entries, err := os.ReadDir(".")
			must(err)
			var names strings.Builder
			for _, entry := range entries {
				names.WriteString(entry.Name() + "\n")
			}
			write("files", names.String())
			touch("done")
		},
		"mask-and-launch": func(arguments []string) {
			must(syscall.Mount("tmpfs", arguments[0], "tmpfs", 0, ""))
			must(syscall.Exec(os.Args[0], []string{os.Args[0], "launch", `{"connect_tcp_ports": []}`, "/usr/bin/true"}, os.Environ()))
		},
		// report-path-access takes a read, a write, and another directory, and prints what the process can do there.
		"report-path-access": func(arguments []string) {
			for _, path := range []string{arguments[0] + "/file", arguments[2] + "/file"} {
				if _, err := os.ReadFile(path); err == nil {
					fmt.Println("read")
				} else {
					fmt.Println("refused")
				}
			}
			for _, directory := range arguments[:2] {
				if file, err := os.OpenFile(directory+"/new", os.O_CREATE|os.O_WRONLY, 0o666); err == nil {
					file.Close()
					fmt.Println("wrote")
				} else {
					fmt.Println("refused")
				}
			}
		},
		// report-path-root takes a read, a write, and another directory and a link to the read one.
		"report-path-root": func(arguments []string) {
			os.Stdout.Write(read(arguments[3] + "/file"))
			if _, err := os.Stat(arguments[2] + "/file"); err == nil {
				fmt.Println("present")
			} else {
				fmt.Println("absent")
			}
			for _, path := range []string{arguments[0] + "/file", arguments[1] + "/file"} {
				if os.Chmod(path, 0o600) == nil {
					fmt.Println("changed")
				} else {
					fmt.Println("kept")
				}
			}
			if file, err := os.OpenFile("/new", os.O_CREATE|os.O_WRONLY, 0o666); err == nil {
				file.Close()
				fmt.Println("wrote")
			} else {
				fmt.Println("refused")
			}
		},
		"report-standard-input": func([]string) {
			var status syscall.Stat_t
			must(syscall.Fstat(0, &status))
			content, err := io.ReadAll(os.Stdin)
			must(err)
			write("standard-input", fmt.Sprintf("%t %d\n", status.Mode&syscall.S_IFMT == syscall.S_IFIFO, len(content)))
		},
		// chmod-a-later-mount launches change-after-mount over a shared tree and mounts below its read path once it runs.
		"chmod-a-later-mount": func(arguments []string) {
			readDirectory, writeDirectory := arguments[0], arguments[1]
			must(syscall.Mount("tmpfs", readDirectory, "tmpfs", 0, ""))
			must(syscall.Mount("", readDirectory, "", syscall.MS_SHARED, ""))
			must(os.Mkdir(readDirectory+"/later", 0o755))
			settings := `{"read_paths": ["` + readDirectory + `", "/etc"], "write_paths": ["` + writeDirectory + `"], "execute_paths": ["/usr"]}`
			launched := exec.Command(os.Args[0], "launch", settings, os.Args[0], "test-command", "change-after-mount", readDirectory+"/later/file", writeDirectory)
			launched.Stdout, launched.Stderr = os.Stdout, os.Stderr
			must(launched.Start())
			await(func() bool { _, err := os.Stat(writeDirectory + "/started"); return err == nil })
			must(syscall.Mount("tmpfs", readDirectory+"/later", "tmpfs", 0, ""))
			write(readDirectory+"/later/file", "content\n")
			touch(writeDirectory + "/mounted")
			must(launched.Wait())
			status, err := os.Stat(readDirectory + "/later/file")
			must(err)
			fmt.Println(status.Mode().Perm())
		},
		"change-after-mount": func(arguments []string) {
			touch(arguments[1] + "/started")
			await(func() bool { _, err := os.Stat(arguments[1] + "/mounted"); return err == nil })
			fmt.Println(os.Chmod(arguments[0], 0o600))
		},
		"count-sleeps": func([]string) {
			all, err := filepath.Glob("/proc/[0-9]*")
			must(err)
			var names []string
			for _, directory := range all {
				names = append(names, string(read(directory+"/comm")))
			}
			seen := countContaining(names, "sleep")
			if _, err := os.Stat("/proc/1"); err == nil {
				seen += "PID 1\n"
			}
			write("seen", seen)
		},
		"record-process-number-and-sleep": func([]string) {
			write("other-service", strconv.Itoa(os.Getpid())+"\n")
			must(syscall.Exec("/usr/bin/sleep", []string{"sleep", "30"}, os.Environ()))
		},
		"record-namespace-and-start-recording": func([]string) {
			testCommands["read-link"]([]string{"/proc/self/ns/ipc", "step"})
			runAfterFile("second", "record-helper-namespace")
		},
		"record-helper-namespace": func([]string) {
			for _, process := range strings.Fields(string(read("/sys/fs/cgroup/first-limiter-0/cgroup.procs"))) {
				testCommands["read-link"]([]string{"/proc/" + process + "/ns/ipc", "helper"})
			}
		},
		"record-settings-and-replace-core-pattern": func([]string) {
			for source, copied := range map[string]string{"/proc/sys/user/max_user_namespaces": "at-step", "/proc/sys/kernel/modules_disabled": "modules-at-step", "/proc/sys/kernel/core_pattern": "core-pattern-at-step"} {
				write(copied, string(read(source)))
			}
			write("/proc/sys/kernel/core_pattern", "|/bin/false\n")
			write("/proc/sys/kernel/modprobe", "/bin/false\n")
		},
		"record-settings-at-service": func([]string) {
			write("modules-at-service", string(read("/proc/sys/kernel/modules_disabled")))
			write("core-pattern-at-service", string(read("/proc/sys/kernel/core_pattern")))
			touch("done")
		},
		"await-subreaper-line": func([]string) {
			await(func() bool { return strings.Contains(string(read("logged")), "place") })
			touch("done")
			time.Sleep(30 * time.Second)
		},
		"report": func(arguments []string) {
			var report strings.Builder
			for line := range strings.Lines(string(read("/proc/self/status"))) {
				if strings.HasPrefix(line, "Cap") || strings.HasPrefix(line, "NoNewPrivs") {
					report.WriteString(line)
				}
			}
			for _, argument := range arguments[1:] {
				report.WriteString("[" + argument + "]\n")
			}
			write(arguments[0]+"/report", report.String())
		},
	}
}
