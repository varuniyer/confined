// The go-accesses command derives the files, ioctl requests, and capabilities that a Go program uses
// beyond its runtime's, and prints them as SELinux rules in CIL and as confined.json settings.
// With -explain it prints the calls that require each permission. If an access is unresolved, it fails.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"confined/generator/packagepools"
	"confined/generator/systemcallnames"
	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/callgraph/rta"
	"golang.org/x/tools/go/callgraph/vta"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

// capabilityOf names the capability that each system call needs.
var capabilityOf = map[string]string{"SYS_ADJTIMEX": "sys_time", "SYS_SETTIMEOFDAY": "sys_time"}

// An element is one argument of a system call, as the parts that are joined to make it: strings are
// concatenated and integers are combined with a bitwise or.
type element []ssa.Value

// An analysis holds the program's call graph, a shortest chain of calls from main or init to each function
// that the program can reach, the accesses whose values it failed to derive, and calls that require each permission.
type analysis struct {
	program        *ssa.Program
	graph          *callgraph.Graph
	unresolved     map[string]bool
	chains         map[*ssa.Function]*target
	callsRequiring map[string][]string
}

// A resolution is one combination of values that arguments take, beside the functions that passed them on,
// from the one that holds the values to the one that makes the system call.
type resolution struct {
	values           []string
	passingFunctions []*ssa.Function
}

// require records the calls through which the program needs a permission, and keeps the shortest of them.
func (a *analysis) require(permission string, passingFunctions []*ssa.Function) {
	calls := callChain(a.chains[passingFunctions[0]])
	for _, function := range passingFunctions[1:] {
		calls = append(calls, function.String())
	}
	if kept, found := a.callsRequiring[permission]; !found || len(calls) < len(kept) || len(calls) == len(kept) && slices.Compare(calls, kept) < 0 {
		a.callsRequiring[permission] = calls
	}
}

func main() {
	explain := flag.Bool("explain", false, "print the calls that require each permission in place of the rules")
	flag.Parse()
	if flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: go-accesses [-explain] <main package pattern>")
		os.Exit(2)
	}
	rules, explanation, unresolved, err := analyze(flag.Arg(0))
	if err != nil {
		fmt.Fprintln(os.Stderr, "go-accesses:", err)
		os.Exit(1)
	}
	if len(unresolved) > 0 {
		for _, access := range unresolved {
			fmt.Fprintln(os.Stderr, "unresolved", access)
		}
		os.Exit(1)
	}
	if *explain {
		fmt.Print(explanation)
		return
	}
	fmt.Print(rules)
}

// analyze returns the rules of the main package that the pattern names and the explanation of their permissions, or
// else its unresolved accesses.
func analyze(pattern string) (string, string, []string, error) {
	loaded, err := packages.Load(&packages.Config{Mode: packages.LoadAllSyntax}, pattern)
	if err != nil {
		return "", "", nil, err
	}
	if packages.PrintErrors(loaded) > 0 {
		return "", "", nil, fmt.Errorf("the package failed to load")
	}
	program, initial := ssautil.AllPackages(loaded, ssa.InstantiateGenerics)
	program.Build()
	mains := ssautil.MainPackages(initial)
	if len(mains) != 1 {
		return "", "", nil, fmt.Errorf("the pattern names %d main packages", len(mains))
	}
	roots := []*ssa.Function{mains[0].Func("main"), mains[0].Func("init")}
	// RTA finds what may be reachable, and VTA narrows the calls through interfaces and function values.
	first := rta.Analyze(roots, true)
	candidates := map[*ssa.Function]bool{}
	for function := range first.Reachable {
		candidates[function] = true
	}
	found := &analysis{program: program, graph: vta.CallGraph(candidates, first.CallGraph), unresolved: map[string]bool{},
		callsRequiring: map[string][]string{}}
	functions := ssautil.AllFunctions(program)
	chains, err := reach(found.graph, roots, packagepools.NewFunctions(functions))
	if err != nil {
		return "", "", nil, err
	}

	found.chains = chains

	systemCallNames, stores := systemcallnames.ByNumber(program), systemcallnames.Stores(functions)

	// files maps each path to whether the program reads it and whether it writes it.
	files := map[string][2]bool{}
	requests, capabilities, pipes := map[int64]bool{}, map[string]bool{}, false
	for function := range chains {
		// The runtime's own accesses are the same in every Go program, so one fixed policy covers them.
		if function.Pkg != nil && (function.Pkg.Pkg.Path() == "runtime" || strings.HasPrefix(function.Pkg.Pkg.Path(), "internal/runtime/")) {
			continue
		}
		for _, block := range reachableBlocks(function) {
			for _, instruction := range block.Instrs {
				call, isCall := instruction.(ssa.CallInstruction)
				var callee *ssa.Function
				if isCall {
					callee = call.Common().StaticCallee()
				}
				// A raw system call function that the program holds as a value takes numbers that only the calls of other functions reveal.
				for _, operand := range instruction.Operands(nil) {
					if held, is := (*operand).(*ssa.Function); is && systemcallnames.IsRaw(held) && (!isCall || operand != &call.Common().Value) {
						found.unresolved[held.String()+" held as a value in "+function.String()+chain(chains[function])] = true
					}
				}
				if callee == nil || callee.Pkg == nil {
					continue
				}
				path, arguments := callee.Pkg.Pkg.Path(), call.Common().Args
				if (path == "syscall" || path == "golang.org/x/sys/unix") && (callee.Name() == "BytePtrFromString" || callee.Name() == "ByteSliceFromString") {
					switch function.Name() {
					case "BytePtrFromString":
					case "openat":
						for _, resolved := range found.resolve(function, []element{{arguments[0]}, {function.Params[2]}}) {
							opened := resolved.values[0]
							flags, _ := strconv.ParseInt(resolved.values[1], 10, 64)
							access := files[opened]
							mode := int(flags) & (syscall.O_WRONLY | syscall.O_RDWR)
							if mode != syscall.O_WRONLY {
								access[0] = true
								found.require("read "+opened, resolved.passingFunctions)
							}
							if mode != syscall.O_RDONLY {
								access[1] = true
								found.require("write "+opened, resolved.passingFunctions)
							}
							files[opened] = access
						}
					default:
						found.unresolved["path access by "+function.String()+chain(chains[function])] = true
					}
					continue
				}
				// The analysis cannot read a function that links to one outside its package, as unix.Prlimit's does.
				// The bodiless functions of package syscall are the runtime's.
				if path == "golang.org/x/sys/unix" && len(callee.Blocks) == 0 && !systemcallnames.IsRaw(callee) {
					found.unresolved["function without Go source "+callee.String()+chain(chains[function])] = true
				}
				// A raw system call function passes its number on, which is read at each call of it.
				if !systemcallnames.IsRaw(callee) || systemcallnames.IsRaw(function) {
					continue
				}
				fixed, isConstant := systemcallnames.Number(arguments[0], stores).(*ssa.Const)
				if !isConstant {
					found.unresolved["system call with a computed number in "+function.String()+chain(chains[function])] = true
					continue
				}
				name, known := systemCallNames[fixed.Int64()]
				if !known {
					name = strconv.FormatInt(fixed.Int64(), 10)
				}
				// Each of these calls is allowed, because it reads an ID of the process's parent or acts on an open
				// descriptor under the permissions that its opening took.
				classified := map[string]bool{"SYS_CLOSE": true, "SYS_FSTAT": true, "SYS_GETPPID": true, "SYS_PREAD64": true,
					"SYS_PWRITE64": true, "SYS_READ": true, "SYS_SYNC_FILE_RANGE": true, "SYS_WRITE": true}[name]
				switch {
				case name == "SYS_IOCTL":
					classified = true
					for _, resolved := range found.resolve(function, []element{{arguments[2]}}) {
						request, _ := strconv.ParseInt(resolved.values[0], 10, 64)
						requests[request] = true
						found.require("ioctl "+ioctlCommand(request), resolved.passingFunctions)
					}
				case name == "SYS_FCNTL":
					classified = true
					// These commands, which read and set a descriptor's own flags, are allowed as they are.
					ruleFree := map[int64]bool{syscall.F_GETFD: true, syscall.F_SETFD: true, syscall.F_GETFL: true, syscall.F_SETFL: true}
					for _, resolved := range found.resolve(function, []element{{arguments[2]}}) {
						command, _ := strconv.ParseInt(resolved.values[0], 10, 64)
						classified = classified && ruleFree[command]
					}
				// A program's own limits, those of process 0, name only the program. Raising a hard limit takes
				// CAP_SYS_RESOURCE, which the derived settings leave out, so such a call fails as the program runs.
				case name == "SYS_PRLIMIT64":
					classified = true
					for _, resolved := range found.resolve(function, []element{{arguments[1]}}) {
						classified = classified && resolved.values[0] == "0"
					}
				case name == "SYS_PIPE2":
					classified, pipes = true, true
					found.require("pipe", []*ssa.Function{function})
				// The openat functions' paths are read above.
				case name == "SYS_OPENAT":
					classified = function.Name() == "openat"
				case capabilityOf[name] != "":
					classified = true
					capabilities[capabilityOf[name]] = true
					found.require("capability "+capabilityOf[name], []*ssa.Function{function})
				}
				if !classified {
					found.unresolved["system call "+name+" in "+function.String()+chain(chains[function])] = true
				}
			}
		}
	}
	if len(found.unresolved) > 0 {
		var unresolved []string
		for access := range found.unresolved {
			unresolved = append(unresolved, access)
		}
		slices.Sort(unresolved)
		return "", "", unresolved, nil
	}
	var permissions []string
	for permission := range found.callsRequiring {
		permissions = append(permissions, permission)
	}
	slices.Sort(permissions)
	var explanation strings.Builder
	for _, permission := range permissions {
		fmt.Fprintf(&explanation, "%s\n\t%s\n", permission, strings.Join(found.callsRequiring[permission], " > "))
	}
	return render(filepath.Base(mains[0].Pkg.Path()), files, requests, capabilities, pipes), explanation.String(), nil, nil
}

// stateLimit and partLimit bound the states of one resolution and the parts of one argument, which a
// string built in a loop grows endlessly. A resolution that passes either counts as unresolved.
const stateLimit, partLimit = 10_000, 16

// resolve returns every combination of values that the arguments take in the function, following parameters to
// the arguments of each caller together, so that the arguments of one call stay paired.
func (a *analysis) resolve(function *ssa.Function, arguments []element) []resolution {
	visited, found := map[string]bool{}, map[string]resolution{}
	var visit func([]element, []*ssa.Function)
	visit = func(arguments []element, passingFunctions []*ssa.Function) {
		var key strings.Builder
		for _, argument := range arguments {
			if len(argument) > partLimit {
				a.unresolved["a value with too many parts, such as "+argument[0].String()] = true
				return
			}
			key.WriteByte('|')
			for _, part := range argument {
				fmt.Fprintf(&key, " %p", part)
			}
		}
		if visited[key.String()] {
			return
		}
		if len(visited) == stateLimit {
			a.unresolved["a value with too many states, in "+arguments[0][0].String()] = true
			return
		}
		visited[key.String()] = true
		a.step(arguments, passingFunctions, visit, found)
	}
	visit(arguments, []*ssa.Function{function})
	var all []resolution
	for _, resolved := range found {
		all = append(all, resolved)
	}
	return all
}

// step replaces one computed part of the arguments with what it is computed from, or records the values.
func (a *analysis) step(arguments []element, passingFunctions []*ssa.Function, visit func([]element, []*ssa.Function), found map[string]resolution) {
	var parameter *ssa.Parameter
	for index, argument := range arguments {
		for position, part := range argument {
			replace := func(parts ...ssa.Value) []element {
				replaced := slices.Clone(arguments)
				replaced[index] = slices.Concat(argument[:position], parts, argument[position+1:])
				return replaced
			}
			switch value := part.(type) {
			case *ssa.Const:
			case *ssa.Parameter:
				parameter = value
			case *ssa.Convert:
				visit(replace(value.X), passingFunctions)
				return
			case *ssa.ChangeType:
				visit(replace(value.X), passingFunctions)
				return
			case *ssa.BinOp:
				if value.Op == token.ADD || value.Op == token.OR {
					visit(replace(value.X, value.Y), passingFunctions)
					return
				}
				a.recordUnresolved(part)
				return
			case *ssa.UnOp:
				// A load of a variable that a closure captured takes each value that the enclosing function stores.
				if free, is := value.X.(*ssa.FreeVar); is && value.Op == token.MUL {
					stores := stored(free, map[ssa.Value]bool{})
					if len(stores) == 0 {
						a.recordUnresolved(free)
					}
					for _, value := range stores {
						visit(replace(value), passingFunctions)
					}
					return
				}
				a.recordUnresolved(part)
				return
			case *ssa.Phi:
				for _, edge := range value.Edges {
					visit(replace(edge), passingFunctions)
				}
				return
			default:
				a.recordUnresolved(part)
				return
			}
		}
	}
	if parameter == nil {
		var values []string
		for _, argument := range arguments {
			first := argument[0].(*ssa.Const)
			if basic, is := first.Type().Underlying().(*types.Basic); is && basic.Info()&types.IsString != 0 {
				var joined strings.Builder
				for _, part := range argument {
					joined.WriteString(constant.StringVal(part.(*ssa.Const).Value))
				}
				values = append(values, joined.String())
				continue
			}
			var combined int64
			for _, part := range argument {
				combined |= part.(*ssa.Const).Int64()
			}
			values = append(values, strconv.FormatInt(combined, 10))
		}
		key := strings.Join(values, "\x00")
		if kept, known := found[key]; !known || len(passingFunctions) < len(kept.passingFunctions) {
			found[key] = resolution{values, passingFunctions}
		}
		return
	}
	function := parameter.Parent()
	node := a.graph.Nodes[function]
	if node == nil || len(node.In) == 0 {
		a.recordUnresolved(parameter)
		return
	}
	for _, edge := range node.In {
		// A value arrives only from a call that the program can make.
		if _, reached := a.chains[edge.Caller.Func]; !reached || !slices.Contains(reachableBlocks(edge.Caller.Func), edge.Site.Block()) {
			continue
		}
		common := edge.Site.Common()
		passed := common.Args
		if common.IsInvoke() {
			passed = append([]ssa.Value{common.Value}, common.Args...)
		}
		replaced := make([]element, len(arguments))
		for index, argument := range arguments {
			replaced[index] = slices.Clone(argument)
			for position, part := range argument {
				if own, is := part.(*ssa.Parameter); is && own.Parent() == function {
					replaced[index][position] = passed[slices.Index(function.Params, own)]
				}
			}
		}
		visit(replaced, append([]*ssa.Function{edge.Caller.Func}, passingFunctions...))
	}
}

func (a *analysis) recordUnresolved(value ssa.Value) {
	where := "a value"
	if function := value.Parent(); function != nil {
		where = value.String() + " in " + function.String() + chain(a.chains[function])
		if position := a.program.Fset.Position(value.Pos()); position.IsValid() {
			where += " at " + position.String()
		}
	}
	a.unresolved[where] = true
}

// An ioctl command is the low 16 bits of its request.
func ioctlCommand(request int64) string { return fmt.Sprintf("%#04x", request&0xffff) }

func typeName(name string) string {
	return strings.Map(func(character rune) rune {
		if character >= 'a' && character <= 'z' || character >= '0' && character <= '9' {
			return character
		}
		return '_'
	}, strings.ToLower(strings.TrimPrefix(name, "/"))) + "_t"
}

func listed(paths []string) []string { return append([]string{}, paths...) }

func render(command string, files map[string][2]bool, requests map[int64]bool, capabilities map[string]bool, pipes bool) string {
	var rules strings.Builder
	domain := typeName(command)
	fmt.Fprintf(&rules, "(type %s)\n", domain)
	var paths []string
	for path := range files {
		paths = append(paths, path)
	}
	slices.Sort(paths)
	var commands []string
	for request := range requests {
		commands = append(commands, ioctlCommand(request))
	}
	slices.Sort(commands)
	landlock := map[string][]string{}
	for _, path := range paths {
		object, class := typeName(path), "file"
		var permissions []string
		if files[path][0] {
			permissions = append(permissions, "read")
			landlock["read_paths"] = append(landlock["read_paths"], path)
		}
		if files[path][1] {
			permissions = append(permissions, "write")
			landlock["write_paths"] = append(landlock["write_paths"], path)
		}
		permissions = append(permissions, "open", "getattr")
		device := strings.HasPrefix(path, "/dev/")
		controlled := device && len(commands) > 0
		if device {
			class = "chr_file"
		}
		if controlled {
			permissions = append(permissions, "ioctl")
		}
		fmt.Fprintf(&rules, "(type %s)\n(filecon %q any (system_u object_r %s ((s0) (s0))))\n", object, path, object)
		fmt.Fprintf(&rules, "(allow %s %s (%s (%s)))\n", domain, object, class, strings.Join(permissions, " "))
		// The analysis treats every ioctl request as one that any opened device can take.
		if controlled {
			fmt.Fprintf(&rules, "(allowx %s %s (ioctl %s (%s)))\n", domain, object, class, strings.Join(commands, " "))
		}
	}
	// A pipe that the program makes carries the program's own domain.
	if pipes {
		fmt.Fprintf(&rules, "(allow %s self (fifo_file (read write getattr)))\n", domain)
	}
	var names []string
	for name := range capabilities {
		names = append(names, name)
	}
	slices.Sort(names)
	if len(names) > 0 {
		fmt.Fprintf(&rules, "(allow %s self (capability (%s)))\n", domain, strings.Join(names, " "))
	}
	// Each list is stated even where it is empty, because confined restricts only what a setting names. A
	// program that resolves opens only files, so it gets empty port and socket lists and a loopback alone.
	// The system call list, allowed_system_calls, comes from go-system-calls.
	settings := map[string]any{
		"name": command, "read_paths": listed(landlock["read_paths"]), "write_paths": listed(landlock["write_paths"]),
		"execute_paths": []string{}, "connect_tcp_ports": []int{}, "bind_tcp_ports": []int{},
		"capabilities": []string{}, "private_network_namespace": struct{}{},
	}
	for _, name := range names {
		settings["capabilities"] = append(settings["capabilities"].([]string), "CAP_"+strings.ToUpper(name))
	}
	encoded, _ := json.Marshal(settings)
	fmt.Fprintf(&rules, "; confined.json: %s\n", encoded)
	return rules.String()
}
