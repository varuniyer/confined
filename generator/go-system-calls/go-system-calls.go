// The go-system-calls command prints the system calls that a Go program's main function and the runtime's assembly
// can make, its ioctl requests, and the arguments of the calls that allowed_arguments limits, as the "syscall", "ioctl",
// "argument", "unrestricted", and "unresolved" (a computed number) lines that generate-configuration reads.
package main

import (
	"flag"
	"fmt"
	"go/constant"
	"go/types"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"confined/generator/packagepools"
	"confined/generator/systemcallnames"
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
	stores := systemcallnames.Stores(functions)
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

	// requestNames maps every constant of golang.org/x/sys/unix that names no system call, among which the
	// ioctl requests are, to its names.
	systemCallNames, requestNames := systemcallnames.ByNumber(program), map[int64][]string{}
	for _, staticSingleAssignmentPackage := range program.AllPackages() {
		if staticSingleAssignmentPackage.Pkg.Path() != "golang.org/x/sys/unix" {
			continue
		}
		scope := staticSingleAssignmentPackage.Pkg.Scope()
		for _, name := range scope.Names() {
			declared, isConstant := scope.Lookup(name).(*types.Const)
			if !isConstant || declared.Val().Kind() != constant.Int || strings.HasPrefix(name, "SYS_") {
				continue
			}
			if value, exact := constant.Int64Val(declared.Val()); exact {
				requestNames[value] = append(requestNames[value], name)
			}
		}
	}

	systemCalls, requests, unresolved := map[string]bool{}, map[string]bool{}, map[string]bool{}
	var lines []string
	// Emptying the New function of an untaken pool can leave another pool untaken, so the analysis repeats. It
	// also repeats where a reached //go:linkname declaration stands for a function that nothing else calls.
	newFunctions := packagepools.NewFunctions(functions)
	linked := linkedFunctions(program, loaded)
	reachable := rta.Analyze(roots, false).Reachable
	for emptied := true; emptied; {
		taken := map[ssa.Value]bool{}
		for function := range reachable {
			for _, block := range function.Blocks {
				for _, instruction := range block.Instrs {
					if call, isCall := instruction.(ssa.CallInstruction); isCall {
						if callee := call.Common().StaticCallee(); callee != nil && callee.String() == packagepools.Get {
							taken[call.Common().Args[0]] = true
						}
					}
				}
			}
		}
		emptied = false
		for function, pool := range newFunctions {
			if !taken[pool] && function.Blocks != nil {
				function.Blocks, emptied = nil, true
			}
		}
		for declaration, target := range linked {
			_, declared := reachable[declaration]
			if _, known := reachable[target]; declared && !known {
				roots, emptied = append(roots, target), true
			}
		}
		if emptied {
			reachable = rta.Analyze(roots, false).Reachable
		}
	}
	resolver := newValueResolver(program, functions, roots, linked)
	argumentLines := resolver.argumentsOfCalls(systemCallNames, stores)
	for function := range reachable {
		for _, block := range function.Blocks {
			for _, instruction := range block.Instrs {
				call, isCall := instruction.(ssa.CallInstruction)
				if !isCall {
					continue
				}
				callee := call.Common().StaticCallee()
				if callee == nil || len(call.Common().Args) == 0 {
					continue
				}
				arguments := call.Common().Args
				if systemcallnames.IsRaw(callee) {
					systemCallNumber, isConstant := systemcallnames.Number(arguments[0], stores).(*ssa.Const)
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
						combinations, unresolvedParts := resolver.resolve(arguments[2:3])
						for _, numbers := range combinations {
							if numbers[0].known {
								request := int64(numbers[0].bits)
								requests[fmt.Sprintf("%#x ", request)+strings.Join(requestNames[request], "|")] = true
							}
						}
						if len(unresolvedParts) > 0 {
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
					call := systemcallnames.LowercaseName(name)
					// The calls of runtimeCalls show the arguments of the runtime's assembly.
					if allowedArguments[call] != nil && !slices.Contains(slices.Collect(maps.Values(runtimeCalls)), call) {
						resolver.addArgumentLines(argumentLines, call, nil, nil)
					}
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
	for line := range argumentLines {
		lines = append(lines, line)
	}
	sort.Strings(lines)
	fmt.Println(strings.Join(lines, "\n"))
}
