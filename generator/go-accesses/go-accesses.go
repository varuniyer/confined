// The go-accesses command derives the files, ioctl requests, and capabilities that a Go program uses
// beyond its runtime's, and prints them as SELinux rules in CIL and as confined.json settings.
// It fails and prints only the unresolved accesses when one depends on a value computed as the program runs.
package main

import (
	"encoding/json"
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

	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/callgraph/rta"
	"golang.org/x/tools/go/callgraph/vta"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

// capabilityOf names the capability that each function of package syscall needs.
var capabilityOf = map[string]string{"Adjtimex": "sys_time", "Settimeofday": "sys_time"}

// An element is one argument of a system call, as the parts that are joined to make it: strings are
// concatenated and integers are combined with a bitwise or.
type element []ssa.Value

// An analysis holds the program's call graph, a shortest chain of calls from main or init to each function
// that the program can reach, and the accesses whose values it failed to derive.
type analysis struct {
	program    *ssa.Program
	graph      *callgraph.Graph
	unresolved map[string]bool
	chains     map[*ssa.Function]*target
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: go-accesses <main package pattern>")
		os.Exit(2)
	}
	rules, unresolved, err := analyze(os.Args[1])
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
	fmt.Print(rules)
}

// analyze returns the rules of the main package that the pattern names, or else its unresolved accesses.
func analyze(pattern string) (string, []string, error) {
	loaded, err := packages.Load(&packages.Config{Mode: packages.LoadAllSyntax}, pattern)
	if err != nil {
		return "", nil, err
	}
	if packages.PrintErrors(loaded) > 0 {
		return "", nil, fmt.Errorf("the package failed to load")
	}
	program, initial := ssautil.AllPackages(loaded, ssa.InstantiateGenerics)
	program.Build()
	mains := ssautil.MainPackages(initial)
	if len(mains) != 1 {
		return "", nil, fmt.Errorf("the pattern names %d main packages", len(mains))
	}
	roots := []*ssa.Function{mains[0].Func("main"), mains[0].Func("init")}
	// RTA finds what may be reachable, and VTA narrows the calls through interfaces and function values.
	first := rta.Analyze(roots, true)
	candidates := map[*ssa.Function]bool{}
	for function := range first.Reachable {
		candidates[function] = true
	}
	found := &analysis{program: program, graph: vta.CallGraph(candidates, first.CallGraph), unresolved: map[string]bool{}}
	chains, err := reach(found.graph, roots)
	if err != nil {
		return "", nil, err
	}

	found.chains = chains

	// The number is that of the architecture the program builds for. It stays nil for a program that leaves
	// package syscall out, which makes zero ioctls.
	var ioctl *int64
	if library := program.ImportedPackage("syscall"); library != nil {
		number := library.Const("SYS_IOCTL").Value.Int64()
		ioctl = &number
	}

	// files maps each path to whether the program reads it and whether it writes it.
	files := map[string][2]bool{}
	requests, capabilities := map[int64]bool{}, map[string]bool{}
	for function := range chains {
		// The runtime's own accesses are the same in every Go program, so one fixed policy covers them.
		if function.Pkg != nil && (function.Pkg.Pkg.Path() == "runtime" || strings.HasPrefix(function.Pkg.Pkg.Path(), "internal/runtime/")) {
			continue
		}
		for _, block := range reachableBlocks(function) {
			for _, instruction := range block.Instrs {
				call, isCall := instruction.(ssa.CallInstruction)
				if !isCall {
					continue
				}
				callee := call.Common().StaticCallee()
				if callee == nil || callee.Pkg == nil {
					continue
				}
				path, arguments := callee.Pkg.Pkg.Path(), call.Common().Args
				if path != "syscall" && path != "golang.org/x/sys/unix" {
					continue
				}
				switch name := callee.Name(); {
				case name == "BytePtrFromString" || name == "ByteSliceFromString":
					switch function.Name() {
					case "BytePtrFromString":
						continue
					case "openat":
					default:
						found.unresolved["path access by "+function.String()+chain(chains[function])] = true
						continue
					}
					for _, values := range found.resolve([]element{{arguments[0]}, {function.Params[2]}}) {
						flags, _ := strconv.ParseInt(values[1], 10, 64)
						access := files[values[0]]
						mode := int(flags) & (syscall.O_WRONLY | syscall.O_RDWR)
						access[0] = access[0] || mode != syscall.O_WRONLY
						access[1] = access[1] || mode != syscall.O_RDONLY
						files[values[0]] = access
					}
				case strings.HasPrefix(name, "Syscall") || strings.HasPrefix(name, "RawSyscall"):
					number, isConstant := arguments[0].(*ssa.Const)
					if isConstant && ioctl != nil && number.Int64() == *ioctl {
						for _, values := range found.resolve([]element{{arguments[2]}}) {
							request, _ := strconv.ParseInt(values[0], 10, 64)
							requests[request] = true
						}
					}
				case name == "socket" || name == "Socket":
					found.unresolved["socket in "+function.String()] = true
				case capabilityOf[name] != "":
					capabilities[capabilityOf[name]] = true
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
		return "", unresolved, nil
	}
	return render(filepath.Base(mains[0].Pkg.Path()), files, requests, capabilities), nil, nil
}

// stateLimit and partLimit bound the states of one resolution and the parts of one argument, which a
// string built in a loop grows endlessly. A resolution that passes either counts as unresolved.
const stateLimit, partLimit = 10_000, 16

// resolve returns every combination of values that the arguments take, following parameters to the
// arguments of each caller together, so that the arguments of one call stay paired.
func (a *analysis) resolve(arguments []element) [][]string {
	visited, found := map[string]bool{}, map[string][]string{}
	var visit func([]element)
	visit = func(arguments []element) {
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
		a.step(arguments, visit, found)
	}
	visit(arguments)
	var all [][]string
	for _, values := range found {
		all = append(all, values)
	}
	return all
}

// step replaces one computed part of the arguments with what it is computed from, or records the values.
func (a *analysis) step(arguments []element, visit func([]element), found map[string][]string) {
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
				visit(replace(value.X))
				return
			case *ssa.ChangeType:
				visit(replace(value.X))
				return
			case *ssa.BinOp:
				if value.Op == token.ADD || value.Op == token.OR {
					visit(replace(value.X, value.Y))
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
						visit(replace(value))
					}
					return
				}
				a.recordUnresolved(part)
				return
			case *ssa.Phi:
				for _, edge := range value.Edges {
					visit(replace(edge))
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
		found[strings.Join(values, "\x00")] = values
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
		visit(replaced)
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

func typeName(name string) string {
	return strings.Map(func(character rune) rune {
		if character >= 'a' && character <= 'z' || character >= '0' && character <= '9' {
			return character
		}
		return '_'
	}, strings.ToLower(strings.TrimPrefix(name, "/"))) + "_t"
}

func listed(paths []string) []string { return append([]string{}, paths...) }

func render(command string, files map[string][2]bool, requests map[int64]bool, capabilities map[string]bool) string {
	var rules strings.Builder
	domain := typeName(command)
	fmt.Fprintf(&rules, "(type %s)\n", domain)
	var paths []string
	for path := range files {
		paths = append(paths, path)
	}
	slices.Sort(paths)
	// An ioctl command is the low 16 bits of its request.
	var commands []string
	for request := range requests {
		commands = append(commands, fmt.Sprintf("%#04x", request&0xffff))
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
