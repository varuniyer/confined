// The go-system-calls command prints the system calls and ioctl requests that a Go program's main function
// can reach and the system calls that the runtime's assembly defines, as the "syscall", "ioctl", and
// "unresolved" lines that allowed-system-calls reads. A number computed as the program runs is unresolved.
package main

import (
	"flag"
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/tools/go/callgraph/rta"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

func main() {
	neverCalled := flag.String("never-called", "", "functions of the main package that the listed runs of the program skip, separated by commas")
	flag.Parse()
	if flag.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "usage: go-system-calls [-never-called function,...] <main package pattern> [argument ...]")
		os.Exit(2)
	}
	// The go command on PATH can pass its work to the Go release that GOTOOLCHAIN or go.mod names, and
	// go/packages asks it for its version with module mode off, where it answers for itself. That release's
	// own go goes first.
	selectedRoot, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		fmt.Fprintln(os.Stderr, "go-system-calls: go env GOROOT:", err)
		os.Exit(1)
	}
	os.Setenv("PATH", filepath.Join(strings.TrimSpace(string(selectedRoot)), "bin")+string(os.PathListSeparator)+os.Getenv("PATH"))
	loaded, err := packages.Load(&packages.Config{Mode: packages.LoadAllSyntax}, flag.Arg(0))
	if err != nil || packages.PrintErrors(loaded) > 0 {
		fmt.Fprintln(os.Stderr, "go-system-calls: the package did not load", err)
		os.Exit(1)
	}
	program, initial := ssautil.AllPackages(loaded, ssa.InstantiateGenerics)
	program.Build()
	functions := ssautil.AllFunctions(program)
	// stores holds every store to a package variable, or to an element of the slice that it holds.
	stores := map[*ssa.Global][]*ssa.Store{}
	for function := range functions {
		for _, block := range function.Blocks {
			for _, instruction := range block.Instrs {
				store, isStore := instruction.(*ssa.Store)
				if !isStore {
					continue
				}
				address := store.Addr
				if element, isElement := address.(*ssa.IndexAddr); isElement {
					if elementLoad, isLoad := element.X.(*ssa.UnOp); isLoad && elementLoad.Op == token.MUL {
						address = elementLoad.X
					}
				}
				if global, isGlobal := address.(*ssa.Global); isGlobal {
					stores[global] = append(stores[global], store)
				}
			}
		}
	}
	removeUntakenBranches(functions, stores, flag.Args()[1:])
	var roots []*ssa.Function
	for _, mainPackage := range ssautil.MainPackages(initial) {
		roots = append(roots, mainPackage.Func("main"), mainPackage.Func("init"))
		// The analysis reads a function without blocks as one without calls, so it skips every call that only that function makes.
		for _, name := range strings.FieldsFunc(*neverCalled, func(separator rune) bool { return separator == ',' }) {
			function := mainPackage.Func(name)
			if function == nil {
				fmt.Fprintln(os.Stderr, "go-system-calls: the main package has no function named", name)
				os.Exit(1)
			}
			function.Blocks = nil
		}
	}
	if len(roots) == 0 {
		fmt.Fprintln(os.Stderr, "go-system-calls: the pattern names no main package")
		os.Exit(1)
	}

	// systemCallNames maps the value of each SYS_ constant to the first of its names in sorted order, in whichever
	// order the packages come, and requestNames maps every other constant of golang.org/x/sys/unix, among
	// which the ioctl requests are, to its names.
	systemCallNames, requestNames := map[int64]string{}, map[int64][]string{}
	for _, staticSingleAssignmentPackage := range program.AllPackages() {
		path := staticSingleAssignmentPackage.Pkg.Path()
		if path != "syscall" && path != "golang.org/x/sys/unix" {
			continue
		}
		scope := staticSingleAssignmentPackage.Pkg.Scope()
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
				if existingName, named := systemCallNames[value]; !named || name < existingName {
					systemCallNames[value] = name
				}
			} else if path == "golang.org/x/sys/unix" {
				requestNames[value] = append(requestNames[value], name)
			}
		}
	}

	systemCalls, requests, unresolved := map[string]bool{}, map[string]bool{}, map[string]bool{}
	var lines []string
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
				case "Syscall", "Syscall6", "RawSyscall", "RawSyscall6", "SyscallNoError", "RawSyscallNoError", "rawSyscallNoError", "rawVforkSyscall", "AllThreadsSyscall", "AllThreadsSyscall6":
					number := arguments[0]
					// A package variable with one store holds that value, as syscall's fcntl64Syscall does.
					if numberLoad, isLoad := number.(*ssa.UnOp); isLoad && numberLoad.Op == token.MUL {
						if global, isGlobal := numberLoad.X.(*ssa.Global); isGlobal && len(stores[global]) == 1 && stores[global][0].Addr == global {
							number = stores[global][0].Val
						}
					}
					systemCallNumber, isConstant := number.(*ssa.Const)
					if !isConstant {
						unresolved["system call in "+function.String()] = true
						continue
					}
					name, known := systemCallNames[systemCallNumber.Int64()]
					if !known {
						name = fmt.Sprint(systemCallNumber.Int64())
					}
					systemCalls[name] = true
					if name == "SYS_IOCTL" && len(arguments) > 2 {
						if request, isConstant := arguments[2].(*ssa.Const); isConstant {
							requests[fmt.Sprintf("%#x ", request.Int64())+strings.Join(requestNames[request.Int64()], "|")] = true
						} else {
							unresolved["ioctl request in "+function.String()] = true
						}
					}
				}
			}
		}
	}
	// The runtime makes its own system calls from assembly, which defines each number it uses.
	packages.Visit(loaded, nil, func(visited *packages.Package) {
		for _, path := range visited.OtherFiles {
			content, err := os.ReadFile(path)
			if visited.PkgPath != "runtime" || err != nil {
				continue
			}
			for _, line := range strings.Split(string(content), "\n") {
				if fields := strings.Fields(line); len(fields) == 3 && fields[0] == "#define" && strings.HasPrefix(fields[1], "SYS_") {
					name := fields[2]
					if systemCallNumber, err := strconv.ParseInt(fields[2], 10, 64); err == nil && systemCallNames[systemCallNumber] != "" {
						name = systemCallNames[systemCallNumber]
					}
					systemCalls[name] = true
				}
			}
		}
	})
	fmt.Fprintf(os.Stderr, "reachable functions: %d\n", len(reachable))
	for prefix, items := range map[string]map[string]bool{"syscall": systemCalls, "ioctl": requests, "unresolved": unresolved} {
		for item := range items {
			lines = append(lines, prefix+" "+item)
		}
	}
	sort.Strings(lines)
	fmt.Println(strings.Join(lines, "\n"))
}
