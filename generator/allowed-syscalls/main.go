//go:generate go run generate.go

// The allowed-syscalls command turns lists of system calls into the allowed_syscalls entry of a service,
// as TOML on standard output. A list line reads "syscall <name or number>", and a name is resolved for
// the architecture in the first argument. A "libc" line stops it.
package main

import (
	"bufio"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	// The import keeps the module that generate.go reads among go.mod's requirements.
	_ "golang.org/x/sys/unix"
)

func run(architecture string, listPaths []string) error {
	architectureNumbers, known := numbers[architecture]
	if !known {
		return fmt.Errorf("numbers.go holds no architecture named %s", architecture)
	}
	// A label is the name a list gave a number, or "number N" while no list has named it.
	labels := map[int64]string{}
	for _, path := range listPaths {
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		defer file.Close()
		lines := bufio.NewScanner(file)
		for lines.Scan() {
			fields := strings.Fields(lines.Text())
			if len(fields) == 2 && fields[0] == "libc" {
				return fmt.Errorf("%s: the libc function %s needs a table of its system calls", path, fields[1])
			}
			if len(fields) != 2 || fields[0] != "syscall" {
				continue
			}
			label := strings.ToLower(strings.TrimPrefix(fields[1], "SYS_"))
			number, known := architectureNumbers[label]
			if parsed, err := strconv.ParseInt(fields[1], 10, 32); err == nil {
				number, known, label = parsed, true, "number "+fields[1]
				for name, named := range architectureNumbers {
					if named == parsed {
						label = name
					}
				}
			}
			if !known {
				return fmt.Errorf("%s: %s has no system call named %s", path, architecture, fields[1])
			}
			if earlier, listed := labels[number]; !listed || strings.HasPrefix(earlier, "number ") {
				labels[number] = label
			}
		}
		if err := lines.Err(); err != nil {
			return err
		}
	}
	if len(labels) == 0 {
		return fmt.Errorf("the lists hold no system call")
	}
	sorted := make([]int64, 0, len(labels))
	for number := range labels {
		sorted = append(sorted, number)
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	fmt.Printf("# System call numbers of %s.\nallowed_syscalls = [\n", architecture)
	for _, number := range sorted {
		fmt.Printf("  %d, # %s\n", number, labels[number])
	}
	fmt.Println("]")
	return nil
}

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: allowed-syscalls <arm64|amd64> <list file>...")
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "allowed-syscalls:", err)
		os.Exit(1)
	}
}
