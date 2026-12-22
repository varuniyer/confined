// Package llvmir finds the system calls that LLVM IR files and AArch64 assembly files reach from a root
// function. Every symbol a body names counts as reachable, a function whose address it takes included.
package llvmir

import (
	"bufio"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// libc's syscall and musl's __syscall_cp and __setxid take a system call's number as their first argument,
// and pass it to the functions after them here, so each call gives the number that their bodies leave variable.
const numberedFunctions = `syscall|__syscall_cp|__setxid|__syscall_cp_c|sccp|do_setxid`

// An IR name is plain or, with other characters, quoted.
const namePattern = `@("[^"]+"|[\w.$-]+)`

var (
	definition   = regexp.MustCompile(`^define .*?` + namePattern + `\(`)
	declaration  = regexp.MustCompile(`^declare .*?` + namePattern + `\(`)
	global       = regexp.MustCompile(`^` + namePattern + ` = `)
	symbol       = regexp.MustCompile(namePattern)
	triple       = regexp.MustCompile(`^target triple = "([^-"]+)`)
	numberedCall = regexp.MustCompile(`@(?:` + numberedFunctions + `)\(i\d+ (?:noundef )?(-?\d+|[^,)]+)`)
	// The second string of an inline assembly call holds its constraints, and its arguments follow.
	assemblyCall = regexp.MustCompile(`asm (?:\w+ )*"((?:[^"\\]|\\.)*)", "([^"]*)"\((.*)\)`)
	// rustix passes the number as a pointer that it makes from an integer constant.
	integer = regexp.MustCompile(`^(?:i\d+ (?:noundef )?(-?\d+)|ptr (?:\w+ )*inttoptr \(i64 (\d+) to ptr\))$`)
	// An assembly file names its functions with .global and loads a system call's number into x8.
	assemblyGlobal = regexp.MustCompile(`^\s*\.globa?l\s+(\S+)`)
	assemblyNumber = regexp.MustCompile(`^\s*mov\s+x8,\s*#?(\d+)`)
)

// A body is a function or a global variable: the symbols it names and the list lines of its operations.
type body struct {
	references []string
	operations []string
}

// A Program holds what Load read. Its Architecture is the first part of the IR files' target triple.
type Program struct {
	bodies       map[string]*body
	isFunction   map[string]bool
	isDeclared   map[string]bool
	isWeak       map[string]bool
	Architecture string
}

func unquoted(name string) string {
	return strings.Trim(name, `"`)
}

// Load reads IR files and, for a path that ends in .s or .S, an assembly file.
func Load(paths []string) (*Program, error) {
	program := &Program{bodies: map[string]*body{}, isFunction: map[string]bool{}, isDeclared: map[string]bool{}, isWeak: map[string]bool{}}
	for _, path := range paths {
		file, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		sourceLines := bufio.NewScanner(file)
		sourceLines.Buffer(nil, 1<<28)
		var current *body
		var currentName string
		var assemblyNames, assemblyOperations []string
		for sourceLines.Scan() {
			line := sourceLines.Text()
			if strings.HasSuffix(strings.ToLower(path), ".s") {
				if match := assemblyGlobal.FindStringSubmatch(line); match != nil {
					assemblyNames = append(assemblyNames, match[1])
				} else if match := assemblyNumber.FindStringSubmatch(line); match != nil {
					assemblyOperations = append(assemblyOperations, "syscall "+match[1])
				}
				continue
			}
			if match := triple.FindStringSubmatch(line); match != nil {
				program.Architecture = match[1]
			} else if match := definition.FindStringSubmatch(line); match != nil {
				currentName, current = unquoted(match[1]), &body{}
				program.bodies[currentName], program.isFunction[currentName] = current, true
			} else if match := declaration.FindStringSubmatch(line); match != nil {
				program.isDeclared[unquoted(match[1])] = true
				program.isWeak[unquoted(match[1])] = strings.HasPrefix(line, "declare extern_weak ")
			} else if match := global.FindStringSubmatch(line); match != nil && current == nil {
				name := unquoted(match[1])
				scan(program.addBody(name), name, line)
				// An alias is a second name of a function, as musl's malloc is.
				if strings.Contains(line, " alias ") {
					program.isFunction[name] = true
				}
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
		for _, name := range assemblyNames {
			program.addBody(name).operations = assemblyOperations
			program.isFunction[name] = true
		}
	}
	return program, nil
}

func (program *Program) addBody(name string) *body {
	added := &body{}
	program.bodies[name] = added
	return added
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
	// The arguments split at the commas outside parentheses, since a range attribute holds commas.
	var arguments []string
	depth, start := 0, 0
	for index, character := range match[3] {
		switch {
		case character == '(':
			depth++
		case character == ')':
			depth--
		case character == ',' && depth == 0:
			arguments = append(arguments, strings.TrimSpace(match[3][start:index]))
			start = index + 1
		}
	}
	arguments = append(arguments, strings.TrimSpace(match[3][start:]))
	// Each input constraint takes the argument at its position, and outputs and clobbers take none.
	position := 0
	var systemCallNumber *string
	for _, constraint := range strings.Split(match[2], ",") {
		if strings.HasPrefix(constraint, "=") || strings.HasPrefix(constraint, "~") {
			continue
		}
		if (constraint == "{x8}" || constraint == "{ax}" || constraint == "{rax}") && position < len(arguments) {
			if value := integer.FindStringSubmatch(arguments[position]); value != nil {
				constant := value[1] + value[2]
				systemCallNumber = &constant
			}
		}
		position++
	}
	if systemCallNumber == nil {
		into.operations = append(into.operations, "unresolved system call in "+name)
	} else {
		into.operations = append(into.operations, "syscall "+*systemCallNumber)
	}
}

// Defines reports whether a file gives the function a body.
func (program *Program) Defines(function string) bool {
	return program.isFunction[function]
}

// Functions returns the sorted names of each defined function, alias, and assembly global.
func (program *Program) Functions() []string {
	names := make([]string, 0, len(program.isFunction))
	for name := range program.isFunction {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Operations returns the sorted list lines that root reaches and the count of reachable functions and
// globals. A reachable function that the files only declare yields a "libc" line, or a "weak" line when
// the declaration is weak, which leaves the function null in a static link that holds no definition.
func (program *Program) Operations(root string) ([]string, int) {
	found := map[string]bool{}
	reachable, pending := map[string]bool{root: true}, []string{root}
	for len(pending) > 0 {
		name := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		reachableBody, defined := program.bodies[name]
		if !defined {
			if program.isWeak[name] {
				found["weak "+name] = true
			} else if program.isDeclared[name] && !strings.HasPrefix(name, "llvm.") {
				found["libc "+name] = true
			}
			continue
		}
		isNumbered := slices.Contains(strings.Split(numberedFunctions, "|"), name)
		for _, line := range reachableBody.operations {
			if !(isNumbered && strings.HasPrefix(line, "unresolved ")) {
				found[line] = true
			}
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
