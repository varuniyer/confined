//go:generate go run -C ../systemcallnumbers generate.go

// The allowed-system-calls command turns lists of system calls into the allowed_system_calls entry of a service,
// as a JSON object on standard output, with names resolved to the numbers of the architecture in the first
// argument.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"confined/generator/systemcallnames"
	"confined/generator/systemcallnumbers"

	// The import keeps the module that generate.go reads among go.mod's requirements.
	_ "golang.org/x/sys/unix"
)

func run(architecture string, listPaths []string) error {
	architectureNumbers, known := systemcallnumbers.SystemCallNumbersByName[architecture]
	if !known {
		return fmt.Errorf("numbers.go holds no architecture named %s", architecture)
	}
	allowed := map[int64]bool{}
	for _, path := range listPaths {
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		defer file.Close()
		lines := bufio.NewScanner(file)
		for lines.Scan() {
			fields := strings.Fields(lines.Text())
			if len(fields) == 2 && fields[0] == "syscall" {
				numberOrName := fields[1]
				systemCallNumber, known := architectureNumbers[systemcallnames.LowercaseName(numberOrName)]
				if parsed, err := strconv.ParseInt(numberOrName, 10, 32); err == nil {
					systemCallNumber, known = parsed, true
				}
				if !known {
					return fmt.Errorf("%s: %s has no system call named %s", path, architecture, numberOrName)
				}
				allowed[systemCallNumber] = true
			}
		}
		if err := lines.Err(); err != nil {
			return err
		}
	}
	if len(allowed) == 0 {
		return fmt.Errorf("the lists hold no system call")
	}
	sorted := make([]int64, 0, len(allowed))
	for systemCallNumber := range allowed {
		sorted = append(sorted, systemCallNumber)
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	// The object holds the one member that the init reads, so a configuration takes it as it is.
	encoded, err := json.MarshalIndent(map[string][]int64{"allowed_system_calls": sorted}, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(encoded))
	return nil
}

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: allowed-system-calls <arm64|amd64> <list file>...")
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "allowed-system-calls:", err)
		os.Exit(1)
	}
}
