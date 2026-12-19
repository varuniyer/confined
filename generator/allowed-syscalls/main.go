//go:generate go run generate.go

// The allowed-syscalls command turns lists of system calls into the allowed_syscalls entry of a service,
// as TOML on standard output, with names resolved for the architecture in the first argument. A "libc"
// line takes the system calls of that function's "row" line, which a libc-table file gives.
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
	// A row gives the fields of a libc-table line after the function's name.
	rows, libcFunctions := map[string][]string{}, map[string]string{}
	// A weak function takes a row only when a table has one.
	weakFunctions := map[string]bool{}
	// A label is the name a list gave a number, or "number N" while no list has named it.
	labels := map[int64]string{}
	add := func(path, numberOrName string) error {
		label := strings.ToLower(strings.TrimPrefix(numberOrName, "SYS_"))
		number, known := architectureNumbers[label]
		if parsed, err := strconv.ParseInt(numberOrName, 10, 32); err == nil {
			number, known, label = parsed, true, "number "+numberOrName
			// Two names can share a number, as fstatat and newfstatat do, and the first in order labels it.
			for name, named := range architectureNumbers {
				if named == parsed && (strings.HasPrefix(label, "number ") || name < label) {
					label = name
				}
			}
		}
		if !known {
			return fmt.Errorf("%s: %s has no system call named %s", path, architecture, numberOrName)
		}
		if earlier, listed := labels[number]; !listed || strings.HasPrefix(earlier, "number ") {
			labels[number] = label
		}
		return nil
	}
	for _, path := range listPaths {
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		defer file.Close()
		lines := bufio.NewScanner(file)
		for lines.Scan() {
			fields := strings.Fields(lines.Text())
			switch {
			case len(fields) == 2 && fields[0] == "architecture":
				if map[string]string{"aarch64": "arm64", "x86_64": "amd64"}[fields[1]] != architecture {
					return fmt.Errorf("%s: the table is for %s", path, fields[1])
				}
			case len(fields) >= 2 && fields[0] == "row":
				rows[fields[1]] = fields[2:]
			case len(fields) == 2 && fields[0] == "libc":
				libcFunctions[fields[1]] = path
			case len(fields) == 2 && fields[0] == "weak":
				weakFunctions[fields[1]] = true
			case len(fields) == 2 && fields[0] == "syscall":
				if err := add(path, fields[1]); err != nil {
					return err
				}
			}
		}
		if err := lines.Err(); err != nil {
			return err
		}
	}
	for function := range weakFunctions {
		if _, tabled := rows[function]; tabled {
			libcFunctions[function] = "a weak line"
		}
	}
	// libc runs a program's main from __libc_start_main, so a program that calls libc takes that row too.
	if len(libcFunctions) > 0 {
		libcFunctions["__libc_start_main"] = "the tables"
	}
	for pending := libcFunctions; len(pending) > 0; {
		next := map[string]string{}
		for function, path := range pending {
			row, tabled := rows[function]
			if !tabled {
				return fmt.Errorf("%s: the libc function %s needs a row in a table", path, function)
			}
			for _, field := range row {
				if needed, isNeed := strings.CutPrefix(field, "needs:"); isNeed {
					if _, seen := libcFunctions[needed]; !seen {
						next[needed] = "the row of " + function
					}
				} else if weak, isWeak := strings.CutPrefix(field, "weak:"); isWeak {
					if _, tabled := rows[weak]; tabled && libcFunctions[weak] == "" {
						next[weak] = "the row of " + function
					}
				} else if field == "unresolved" {
					return fmt.Errorf("%s: the libc function %s reaches a system call with a variable number", path, function)
				} else if err := add("the row of "+function, field); err != nil {
					return err
				}
			}
		}
		for function, path := range next {
			libcFunctions[function] = path
		}
		pending = next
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
		fmt.Fprintln(os.Stderr, "usage: allowed-syscalls <arm64|amd64> <list or table file>...")
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "allowed-syscalls:", err)
		os.Exit(1)
	}
}
