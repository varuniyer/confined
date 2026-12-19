// Package llvmir finds the system calls that LLVM IR files and AArch64 assembly files reach from a root
// function. Every symbol a body names counts as reachable, a function whose address it takes included.
package llvmir

import (
	"bufio"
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
	// libc's syscall takes a system call's number as its first argument.
	numberedCall = regexp.MustCompile(`@syscall\(i64 (?:noundef )?(-?\d+|[^,)]+)`)
	// The second string of an inline assembly call holds its constraints, and its arguments follow.
	assemblyCall = regexp.MustCompile(`asm (?:\w+ )*"((?:[^"\\]|\\.)*)", "([^"]*)"\((.*)\)`)
	integer      = regexp.MustCompile(`^i\d+ (?:noundef )?(-?\d+)$`)
)

// A body is a function or a global variable: the symbols it names and the list lines of its operations.
type body struct {
	references []string
	operations []string
}

// A Program holds what Load read.
type Program struct {
	bodies     map[string]*body
	isFunction map[string]bool
	isDeclared map[string]bool
}

func unquoted(name string) string {
	return strings.Trim(name, `"`)
}

// Load reads IR files.
func Load(paths []string) (*Program, error) {
	program := &Program{bodies: map[string]*body{}, isFunction: map[string]bool{}, isDeclared: map[string]bool{}}
	for _, path := range paths {
		file, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		sourceLines := bufio.NewScanner(file)
		sourceLines.Buffer(nil, 1<<28)
		var current *body
		var currentName string
		for sourceLines.Scan() {
			line := sourceLines.Text()
			if match := definition.FindStringSubmatch(line); match != nil {
				currentName, current = unquoted(match[1]), &body{}
				program.bodies[currentName], program.isFunction[currentName] = current, true
			} else if match := declaration.FindStringSubmatch(line); match != nil {
				program.isDeclared[unquoted(match[1])] = true
			} else if match := global.FindStringSubmatch(line); match != nil && current == nil {
				name := unquoted(match[1])
				added := &body{}
				program.bodies[name] = added
				scan(added, name, line)
			}
			if current != nil {
				scan(current, currentName, line)
				if line == "}" {
					current = nil
				}
			}
		}
		file.Close()
		if err := sourceLines.Err(); err != nil {
			return nil, err
		}
	}
	return program, nil
}

// scan adds what one line of a body names and yields.
func scan(into *body, name, line string) {
	for _, match := range symbol.FindAllStringSubmatch(line, -1) {
		into.references = append(into.references, unquoted(match[1]))
	}
	for _, match := range numberedCall.FindAllStringSubmatch(line, -1) {
		if _, err := strconv.Atoi(match[1]); err == nil {
			into.operations = append(into.operations, "syscall "+match[1])
		} else {
			into.operations = append(into.operations, "unresolved system call in "+name)
		}
	}
	match := assemblyCall.FindStringSubmatch(line)
	if match == nil || !(strings.Contains(match[1], "svc") || strings.Contains(match[1], "syscall")) {
		return
	}
	arguments := strings.Split(match[3], ", ")
	// Each input constraint takes the argument at its position, and outputs and clobbers take none.
	position := 0
	var number *string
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
		into.operations = append(into.operations, "unresolved system call in "+name)
	} else {
		into.operations = append(into.operations, "syscall "+*number)
	}
}

// Defines reports whether a file gives the function a body.
func (program *Program) Defines(function string) bool {
	return program.isFunction[function]
}

// Operations returns the sorted list lines that root reaches and the count of reachable functions and
// globals. A reachable function that the files only declare yields a "libc" line.
func (program *Program) Operations(root string) ([]string, int) {
	found := map[string]bool{}
	reachable, pending := map[string]bool{root: true}, []string{root}
	for len(pending) > 0 {
		name := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		reachableBody, defined := program.bodies[name]
		if !defined {
			if program.isDeclared[name] && !strings.HasPrefix(name, "llvm.") {
				found["libc "+name] = true
			}
			continue
		}
		for _, line := range reachableBody.operations {
			found[line] = true
		}
		for _, referenced := range reachableBody.references {
			if !reachable[referenced] {
				reachable[referenced] = true
				pending = append(pending, referenced)
			}
		}
	}
	lines := make([]string, 0, len(found))
	for line := range found {
		lines = append(lines, line)
	}
	sort.Strings(lines)
	return lines, len(reachable)
}
