// The go-operations command prints the system calls and ioctl requests that a Go program's main
// function can reach. A call whose number is a variable at its call site counts as unresolved.
package main

import (
	"fmt"
	"go/constant"
	"go/types"
	"os"
	"sort"
	"strings"

	"golang.org/x/tools/go/callgraph/rta"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: go-operations <main package pattern>")
		os.Exit(2)
	}
	loaded, err := packages.Load(&packages.Config{Mode: packages.LoadAllSyntax}, os.Args[1])
	if err != nil || packages.PrintErrors(loaded) > 0 {
		fmt.Fprintln(os.Stderr, "go-operations: the package did not load", err)
		os.Exit(1)
	}
	program, initial := ssautil.AllPackages(loaded, ssa.InstantiateGenerics)
	program.Build()
	var roots []*ssa.Function
	for _, mainPackage := range ssautil.MainPackages(initial) {
		roots = append(roots, mainPackage.Func("main"), mainPackage.Func("init"))
	}
	if len(roots) == 0 {
		fmt.Fprintln(os.Stderr, "go-operations: the pattern names no main package")
		os.Exit(1)
	}

	// syscallNames maps the value of each SYS_ constant to its name, and requestNames does so for every
	// other constant of golang.org/x/sys/unix, among which the ioctl requests are.
	syscallNames, requestNames := map[int64]string{}, map[int64][]string{}
	for _, ssaPackage := range program.AllPackages() {
		path := ssaPackage.Pkg.Path()
		if path != "syscall" && path != "golang.org/x/sys/unix" {
			continue
		}
		scope := ssaPackage.Pkg.Scope()
		for _, name := range scope.Names() {
			declared, isConstant := scope.Lookup(name).(*types.Const)
			if !isConstant || declared.Val().Kind() != constant.Int {
				continue
			}
			value, exact := constant.Int64Val(declared.Val())
			if !exact {
				continue
			}
			if strings.HasPrefix(name, "SYS_") {
				syscallNames[value] = name
			} else if path == "golang.org/x/sys/unix" {
				requestNames[value] = append(requestNames[value], name)
			}
		}
	}

	syscalls, requests, unresolved := map[string]bool{}, map[string]bool{}, map[string]bool{}
	reachable := rta.Analyze(roots, false).Reachable
	for function := range reachable {
		for _, block := range function.Blocks {
			for _, instruction := range block.Instrs {
				call, isCall := instruction.(ssa.CallInstruction)
				if !isCall {
					continue
				}
				callee := call.Common().StaticCallee()
				if callee == nil || callee.Pkg == nil || len(call.Common().Args) == 0 {
					continue
				}
				switch callee.Pkg.Pkg.Path() {
				case "syscall", "golang.org/x/sys/unix", "internal/runtime/syscall/linux", "internal/runtime/syscall":
				default:
					continue
				}
				arguments := call.Common().Args
				// Each of these functions takes the system call's number as its first argument.
				switch callee.Name() {
				case "Syscall", "Syscall6", "RawSyscall", "RawSyscall6", "SyscallNoError", "RawSyscallNoError", "rawSyscallNoError", "rawVforkSyscall":
					number, isConstant := arguments[0].(*ssa.Const)
					if !isConstant {
						unresolved["system call in "+function.String()] = true
						continue
					}
					name, known := syscallNames[number.Int64()]
					if !known {
						name = fmt.Sprint(number.Int64())
					}
					syscalls[name] = true
					if name == "SYS_IOCTL" && len(arguments) > 2 {
						if request, isConstant := arguments[2].(*ssa.Const); isConstant {
							requests[strings.Join(requestNames[request.Int64()], "|")+fmt.Sprintf(" (%#x)", request.Int64())] = true
						} else {
							unresolved["ioctl request in "+function.String()] = true
						}
					}
				}
			}
		}
	}
	fmt.Printf("reachable functions: %d\n", len(reachable))
	for _, group := range []struct {
		title string
		items map[string]bool
	}{{"system calls", syscalls}, {"ioctl requests", requests}, {"unresolved", unresolved}} {
		names := make([]string, 0, len(group.items))
		for name := range group.items {
			names = append(names, name)
		}
		sort.Strings(names)
		fmt.Printf("%s (%d): %s\n", group.title, len(names), strings.Join(names, " "))
	}
}
