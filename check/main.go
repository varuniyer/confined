// Command check runs every check of this repository, from its root, as root on a throwaway Fedora instance or CI image
// with the newest stable Go on PATH. The checks run as nobody on a copy of the checkout, and then the init's tests run as root.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	gocichecks "Go-CI-checks"
)

// committedLists is the directory of the committed system call lists, from the root.
const committedLists = "generator/init-system-calls"

func main() {
	gocichecks.ExitOnFailure(func() error {
		switch {
		case len(os.Args) == 3 && os.Args[1] == "unprivileged":
			return unprivilegedChecks(os.Args[2])
		case len(os.Args) == 2 && os.Args[1] == "write-system-call-lists":
			return writeSystemCallLists()
		}
		return checkAll()
	})
}

func checkAll() error {
	work, err := gocichecks.WorkDirectory(map[string]string{"repository": ".", "TOML-to-JSON": "../TOML-to-JSON"})
	defer os.RemoveAll(work)
	if err == nil {
		err = gocichecks.RunUnprivileged(work, "unprivileged", work)
	}
	if err != nil {
		return err
	}
	return rootTests(work)
}

func unprivilegedChecks(work string) error {
	repository := filepath.Join(work, "repository")
	for _, module := range []string{"init", "generator"} {
		directory := filepath.Join(repository, module)
		if err := gocichecks.Run(os.Stdout, directory, nil, "go", "get", "-u", "-t", "./..."); err != nil {
			return err
		}
		if err := gocichecks.Run(os.Stdout, directory, nil, "go", "mod", "tidy"); err != nil {
			return err
		}
	}
	moduleCheck := func(module string) gocichecks.Check {
		return gocichecks.Check{Name: "module_checks " + module, Body: func(log io.Writer) error {
			return moduleChecks(log, work, filepath.Join(repository, module))
		}}
	}
	return gocichecks.InParallel([]gocichecks.Check{
		moduleCheck("."),
		moduleCheck("init"),
		moduleCheck("generator"),
		{Name: "fuzz FuzzAnswerLease", Body: func(log io.Writer) error {
			return gocichecks.Run(log, repository+"/init", nil, "go", "test", "-run", "^$", "-fuzz", "^FuzzAnswerLease$", "-fuzztime", "60s", "./dhcp-client")
		}},
		{Name: "standard_library_check", Body: func(log io.Writer) error { return standardLibraryCheck(log, repository) }},
		{Name: "system_call_lists", Body: func(log io.Writer) error {
			return systemCallLists(log, repository, filepath.Join(work, "bin"), filepath.Join(work, "lists"), true)
		}},
		{Name: "init_test_binary", Body: func(log io.Writer) error { return initTestBinary(log, work, filepath.Join(repository, "init")) }},
	})
}

func moduleChecks(log io.Writer, work, directory string) error {
	if err := gocichecks.Gofmt(log, directory); err != nil {
		return err
	}
	for _, arguments := range [][]string{{"vet", "./..."}, {"test", "./..."}, {"run", "golang.org/x/vuln/cmd/govulncheck@latest", "./..."}} {
		if err := gocichecks.Run(log, directory, nil, "go", arguments...); err != nil {
			return err
		}
	}
	for _, architecture := range gocichecks.Architectures {
		if err := gocichecks.Run(log, directory, []string{"GOARCH=" + architecture}, "go", "build", "-o", work+"/build-"+architecture+"/", "./..."); err != nil {
			return err
		}
	}
	return nil
}

// Every package that a command of the init module compiles in belongs to the standard library or the module.
func standardLibraryCheck(log io.Writer, repository string) error {
	for _, architecture := range gocichecks.Architectures {
		if err := gocichecks.OutsideImports(log, repository+"/init", []string{"GOARCH=" + architecture}, nil, "./..."); err != nil {
			return err
		}
	}
	return nil
}

// systemCallLists writes the system call lists of the init's commands under lists. A changed list shows that a module
// update or a new Go release changed what the generator prints, and compare fails on one.
func systemCallLists(log io.Writer, repository, tools, lists string, compare bool) error {
	if err := gocichecks.Run(log, repository+"/generator", nil, "go", "build", "-o", tools+"/", "./go-system-calls", "./allowed-system-calls"); err != nil {
		return err
	}
	writeList := func(name, directory string, env []string, command string, arguments ...string) error {
		path := filepath.Join(lists, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		printed, err := gocichecks.CapturedOutput(log, directory, env, command, arguments...)
		if err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte(printed+"\n"), 0o644); err != nil {
			return err
		}
		if !compare {
			return nil
		}
		if err := gocichecks.Run(log, repository, nil, "diff", "--unified", filepath.Join(committedLists, name), path); err != nil {
			fmt.Fprintln(log, "The system call lists are stale. Write them again with go run ./check write-system-call-lists.")
			return err
		}
		return nil
	}
	committed := lists
	if compare {
		committed = filepath.Join(repository, committedLists)
	}
	for _, command := range []string{".", "subreaper", "connection-limiter", "outbound-proxy"} {
		for _, architecture := range gocichecks.Architectures {
			list := filepath.Join(command, architecture+".list")
			if err := writeList(list, repository+"/init", []string{"GOARCH=" + architecture}, tools+"/go-system-calls", "./"+command); err != nil {
				return err
			}
			if err := writeList(strings.TrimSuffix(list, ".list")+".json", repository, nil, tools+"/allowed-system-calls", architecture, filepath.Join(committed, list)); err != nil {
				return err
			}
		}
	}
	return nil
}

func writeSystemCallLists() error {
	repository, err := os.Getwd()
	if err != nil {
		return err
	}
	tools, err := os.MkdirTemp("", "tools.")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tools)
	if err := os.Setenv("CGO_ENABLED", "0"); err != nil {
		return err
	}
	return systemCallLists(os.Stdout, repository, tools, filepath.Join(repository, committedLists), false)
}

func initTestBinary(log io.Writer, work, directory string) error {
	commands := work + "/commands/"
	for _, arguments := range [][]string{{"build", "-o", commands, "./..."}, {"test", "-c", "-o", commands + "init.test", "."},
		{"test", "-c", "-o", commands + "packet-filter.test", "./packet-filter"}, {"test", "-c", "-o", commands + "dhcp-client.test", "./dhcp-client"}} {
		if err := gocichecks.Run(log, directory, nil, "go", arguments...); err != nil {
			return err
		}
	}
	return nil
}

// rootTests runs the tests that skip in the unprivileged checks, and a skip fails the check. The init's PID namespace
// tests take user 0 and the commands beside the test binary. The packet filter's and restricted address's take CAP_BPF.
// The DHCP client's netlink test changes its network namespace's addresses and routes, so it takes a new one.
func rootTests(work string) error {
	var printed strings.Builder
	log := io.MultiWriter(os.Stdout, &printed)
	for _, test := range []string{"init.test", "packet-filter.test", "dhcp-client.test"} {
		// Fedora mounts /tmp with nosuid, and a test executes a set-group-ID binary from TMPDIR.
		command := gocichecks.PreparedCommand(work+"/repository/init", []string{"TMPDIR=" + filepath.Join(work, gocichecks.TemporaryName)}, work+"/commands/"+test, "-test.v")
		command.Stdout, command.Stderr = log, log
		if test == "dhcp-client.test" {
			command.Env = append(command.Env, "NETWORK_NAMESPACE_TEST=1")
			command.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
		}
		if err := gocichecks.RunPrepared(command); err != nil {
			return err
		}
	}
	skipped := false
	for line := range strings.Lines(printed.String()) {
		if strings.Contains(line, "--- SKIP") {
			fmt.Print(line)
			skipped = true
		}
	}
	if skipped {
		return errors.New("a test was skipped")
	}
	return nil
}
