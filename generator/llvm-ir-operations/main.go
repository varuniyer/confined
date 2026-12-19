// The llvm-ir-operations command prints what LLVM IR files reach from a root function: "syscall" lines
// for system calls with constant numbers, "libc" lines for functions the files only declare, and
// "unresolved" lines. rustc writes a Rust program's file under fat LTO with --emit=llvm-ir.
package main

import (
	"bufio"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// An IR name is plain or, with other characters, quoted.
const namePattern = `@("[^"]+"|[\w.$-]+)`

var (
	definition  = regexp.MustCompile(`^define .*?` + namePattern + `\(`)
	declaration = regexp.MustCompile(`^declare .*?` + namePattern + `\(`)
	global      = regexp.MustCompile(`^` + namePattern + ` = `)
	symbol      = regexp.MustCompile(namePattern)
	// A call of libc's syscall function gives the number as its first argument.
	syscallCall = regexp.MustCompile(`@syscall\(i64 (?:noundef )?(-?\d+|[^,)]+)`)
	// The second string of an inline assembly call holds its constraints, and its arguments follow.
	assemblyCall = regexp.MustCompile(`asm (?:\w+ )*"((?:[^"\\]|\\.)*)", "([^"]*)"\((.*)\)`)
	integer      = regexp.MustCompile(`^i\d+ (?:noundef )?(-?\d+)$`)
)

func unquoted(name string) string {
	return strings.Trim(name, `"`)
}

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: llvm-ir-operations <root function> <file.ll>...")
		os.Exit(2)
	}
	// A body is the lines of a function, or the one line of a global variable with its initializer.
	bodies, isFunction, isDeclared := map[string][]string{}, map[string]bool{}, map[string]bool{}
	for _, path := range os.Args[2:] {
		file, err := os.Open(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, "llvm-ir-operations:", err)
			os.Exit(1)
		}
		lines := bufio.NewScanner(file)
		lines.Buffer(nil, 1<<28)
		var current *string
		for lines.Scan() {
			line := lines.Text()
			if match := definition.FindStringSubmatch(line); match != nil {
				name := unquoted(match[1])
				current, isFunction[name] = &name, true
			} else if match := declaration.FindStringSubmatch(line); match != nil {
				isDeclared[unquoted(match[1])] = true
			} else if match := global.FindStringSubmatch(line); match != nil && current == nil {
				bodies[unquoted(match[1])] = []string{line}
			}
			if current != nil {
				bodies[*current] = append(bodies[*current], line)
				if line == "}" {
					current = nil
				}
			}
		}
		file.Close()
	}
	if !isFunction[os.Args[1]] {
		fmt.Fprintln(os.Stderr, "llvm-ir-operations: the files define no function", os.Args[1])
		os.Exit(1)
	}
	found := map[string]bool{}
	reachable, pending := map[string]bool{os.Args[1]: true}, []string{os.Args[1]}
	for len(pending) > 0 {
		name := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		body, defined := bodies[name]
		if !defined {
			if isDeclared[name] && !strings.HasPrefix(name, "llvm.") {
				found["libc "+name] = true
			}
			continue
		}
		for _, line := range body {
			// Every symbol a reachable body names is reachable, a function whose address it takes included.
			for _, match := range symbol.FindAllStringSubmatch(line, -1) {
				if referenced := unquoted(match[1]); !reachable[referenced] {
					reachable[referenced] = true
					pending = append(pending, referenced)
				}
			}
			for _, match := range syscallCall.FindAllStringSubmatch(line, -1) {
				if _, err := strconv.Atoi(match[1]); err == nil {
					found["syscall "+match[1]] = true
				} else {
					found["unresolved system call in "+name] = true
				}
			}
			match := assemblyCall.FindStringSubmatch(line)
			if match == nil || !(strings.Contains(match[1], "svc") || strings.Contains(match[1], "syscall")) {
				continue
			}
			// Each input constraint takes the argument at its position, and outputs and clobbers take none.
			position := 0
			var number *string
			arguments := strings.Split(match[3], ", ")
			for _, constraint := range strings.Split(match[2], ",") {
				if strings.HasPrefix(constraint, "=") || strings.HasPrefix(constraint, "~") {
					continue
				}
				if (constraint == "{x8}" || constraint == "{ax}" || constraint == "{rax}") && position < len(arguments) {
					if value := integer.FindStringSubmatch(arguments[position]); value != nil {
						number = &value[1]
					}
				}
				position++
			}
			if number == nil {
				found["unresolved system call in "+name] = true
			} else {
				found["syscall "+*number] = true
			}
		}
	}
	lines := make([]string, 0, len(found))
	for line := range found {
		lines = append(lines, line)
	}
	sort.Strings(lines)
	fmt.Fprintf(os.Stderr, "reachable functions and globals: %d\n", len(reachable))
	fmt.Println(strings.Join(lines, "\n"))
}
