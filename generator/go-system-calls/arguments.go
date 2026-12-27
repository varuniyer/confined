package main

import (
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"path/filepath"
	"slices"
	"strings"

	"confined/generator/systemcallnames"
	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/callgraph/rta"
	"golang.org/x/tools/go/callgraph/vta"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/types/typeutil"
)

// allowedArguments holds each call whose arguments allowed_arguments limits, as groups of arguments that are read
// together, each argument at its index among the call's.
var allowedArguments = map[string][][]argument{
	"prctl":      {{{"option", 0}}},
	"fcntl":      {{{"cmd", 1}}},
	"clone":      {{{"flags", 0}}},
	"setsockopt": {{{"level", 1}, {"optname", 2}}},
	"getsockopt": {{{"level", 1}, {"optname", 2}}},
	"mmap":       {{{"prot", 2}}, {{"flags", 3}}},
	"mprotect":   {{{"prot", 2}}},
	"madvise":    {{{"advice", 2}}},
}

type argument struct {
	name  string
	index int
}

// runtimeCalls names the runtime's assembly functions that make a limited call with their own arguments.
var runtimeCalls = map[string]string{"runtime.sysMmap": "mmap", "runtime.madvise": "madvise", "runtime.clone": "clone"}

// A valueResolver follows values back to constants through the program's calls. linkedDeclarations maps a function
// to its //go:linkname declarations, whose calls pass it values too.
type valueResolver struct {
	program            *ssa.Program
	graph              *callgraph.Graph
	conversions        interfaceConversions
	runnable           map[*ssa.Function]bool
	linkedDeclarations map[*ssa.Function][]*ssa.Function
}

// interfaceConversions holds the functions and the types of values that the runnable functions convert to interfaces.
type interfaceConversions struct {
	functions map[*ssa.Function]bool
	types     typeutil.Map
}

// newValueResolver returns a valueResolver over the functions that the roots reach and
// every function of the runtime, which assembly and the compiler also call from outside the Go call graph.
func newValueResolver(program *ssa.Program, functions map[*ssa.Function]bool, roots []*ssa.Function,
	linked map[*ssa.Function]*ssa.Function) *valueResolver {
	roots = slices.Clone(roots)
	for function := range functions {
		if function.Pkg != nil && function.TypeParams().Len() == 0 && len(function.Blocks) > 0 &&
			(function.Pkg.Pkg.Path() == "runtime" || strings.HasPrefix(function.Pkg.Pkg.Path(), "internal/runtime/")) {
			roots = append(roots, function)
		}
	}
	analyzed := rta.Analyze(roots, true)
	runnable := map[*ssa.Function]bool{}
	for function := range analyzed.Reachable {
		runnable[function] = true
	}
	// RTA finds what may be reachable, and VTA narrows the calls through interfaces and function values.
	resolver := &valueResolver{program: program, graph: vta.CallGraph(runnable, analyzed.CallGraph), linkedDeclarations: map[*ssa.Function][]*ssa.Function{},
		runnable: runnable, conversions: interfaceConversions{functions: map[*ssa.Function]bool{}}}
	for declaration, target := range linked {
		resolver.linkedDeclarations[target] = append(resolver.linkedDeclarations[target], declaration)
	}
	for function := range runnable {
		for _, block := range function.Blocks {
			for _, instruction := range block.Instrs {
				if conversion, is := instruction.(*ssa.MakeInterface); is {
					switch value := conversion.X.(type) {
					case *ssa.Function:
						resolver.conversions.functions[value] = true
					case *ssa.MakeClosure:
						resolver.conversions.functions[value.Fn.(*ssa.Function)] = true
					}
					resolver.conversions.types.Set(conversion.X.Type(), true)
				}
			}
		}
	}
	return resolver
}

// argumentsOfCalls returns the "argument" and "unrestricted" lines of every limited call of the runnable functions.
func (r *valueResolver) argumentsOfCalls(systemCallNames map[int64]string, stores map[*ssa.Global][]*ssa.Store) map[string]bool {
	lines := map[string]bool{}
	var heldAsValue []string
	for function := range r.runnable {
		for _, block := range function.Blocks {
			for _, instruction := range block.Instrs {
				call, isCall := instruction.(ssa.CallInstruction)
				// A raw system call function that the program holds as a value takes arguments that only the holder of the value passes.
				for _, operand := range instruction.Operands(nil) {
					if held, is := (*operand).(*ssa.Function); is && systemcallnames.IsRaw(held) && (!isCall || operand != &call.Common().Value) {
						heldAsValue = append(heldAsValue, held.String()+" held as a value in "+function.String())
					}
				}
				if !isCall {
					continue
				}
				callee := call.Common().StaticCallee()
				if callee == nil || len(call.Common().Args) == 0 {
					continue
				}
				arguments := call.Common().Args
				if wrapped, is := runtimeCalls[callee.String()]; is {
					r.addArgumentLines(lines, wrapped, arguments, function)
				}
				if !systemcallnames.IsRaw(callee) {
					continue
				}
				if value, isConstant := systemcallnames.Number(arguments[0], stores).(*ssa.Const); isConstant {
					r.addArgumentLines(lines, systemcallnames.LowercaseName(systemCallNames[value.Int64()]), arguments[1:], function)
				}
			}
		}
	}
	if len(heldAsValue) > 0 {
		for call, groups := range allowedArguments {
			for _, group := range groups {
				for _, item := range group {
					lines[fmt.Sprintf("unrestricted %s %s in the program: %s", call, item.name, slices.Min(heldAsValue))] = true
				}
			}
		}
	}
	return lines
}

// A number is what one value holds on one path, unresolved where the analysis cannot follow it there.
type number struct {
	bits  uint64
	known bool
}

// resolve returns every combination of numbers that the values take, one number for each value, and for each
// value that is unresolved on some path a description of where it stops. A bitwise or holds the bits of its operands.
func (r *valueResolver) resolve(values []ssa.Value) (combinations [][]number, unresolved map[int]string) {
	visited, found := map[string]bool{}, map[string]bool{}
	unresolved = map[int]string{}
	// An element without parts is one that is unresolved on the path.
	var visit func(elements [][]ssa.Value)
	visit = func(elements [][]ssa.Value) {
		var key strings.Builder
		for _, parts := range elements {
			names := make([]string, len(parts))
			for index, part := range parts {
				names[index] = fmt.Sprintf("%p", part)
			}
			slices.Sort(names)
			key.WriteString(strings.Join(slices.Compact(names), " ") + "|")
		}
		if visited[key.String()] {
			return
		}
		// The limit bounds the states of one resolution. A resolution that passes it counts as unresolved.
		if len(visited) >= 10_000 {
			for element := range elements {
				unresolved[element] = "a value with too many states"
			}
			return
		}
		visited[key.String()] = true
		unresolve := func(description string, picks func(element int) bool) {
			replaced := slices.Clone(elements)
			for element := range replaced {
				if picks(element) {
					replaced[element] = nil
					if previous, stated := unresolved[element]; !stated || description < previous {
						unresolved[element] = description
					}
				}
			}
			visit(replaced)
		}
		// A parameter waits until every other part is followed back to a constant or a parameter, so that the
		// caller's arguments replace all of a function's parameters at once.
		var parameter *ssa.Parameter
		for element, parts := range elements {
			for position, part := range parts {
				if held, is := part.(*ssa.Parameter); is {
					parameter = held
					continue
				}
				if constantPart, isConstant := part.(*ssa.Const); isConstant {
					if _, integer := numberOf(constantPart); integer {
						continue
					}
				}
				replace := func(replacements ...ssa.Value) {
					replaced := slices.Clone(elements)
					replaced[element] = nil
					for _, value := range slices.Concat(parts[:position], parts[position+1:], replacements) {
						if !slices.Contains(replaced[element], value) {
							replaced[element] = append(replaced[element], value)
						}
					}
					visit(replaced)
				}
				fail := func() { unresolve(r.describe(part), func(other int) bool { return other == element }) }
				switch value := part.(type) {
				case *ssa.Convert:
					if basic, is := value.X.Type().Underlying().(*types.Basic); is && basic.Info()&types.IsInteger != 0 {
						replace(value.X)
					} else {
						fail()
					}
				case *ssa.ChangeType:
					replace(value.X)
				case *ssa.BinOp:
					if value.Op == token.OR {
						replace(value.X, value.Y)
					} else {
						fail()
					}
				case *ssa.Phi:
					for edge, predecessor := range value.Block().Preds {
						if len(predecessor.Instrs) > 0 {
							replace(value.Edges[edge])
						}
					}
				case *ssa.UnOp:
					// A load of a local or captured variable takes each value that is stored in it.
					stores, complete := stored(value.X, map[ssa.Value]bool{})
					if value.Op != token.MUL || !complete || len(stores) == 0 {
						fail()
						return
					}
					for _, store := range stores {
						replace(store)
					}
				default:
					fail()
				}
				return
			}
		}
		if parameter != nil {
			function := parameter.Parent()
			r.callers(elements, function, visit, func() {
				unresolve(r.describe(parameter), func(element int) bool {
					return slices.ContainsFunc(elements[element], func(part ssa.Value) bool {
						held, is := part.(*ssa.Parameter)
						return is && held.Parent() == function
					})
				})
			})
			return
		}
		numbers := make([]number, len(elements))
		for element, parts := range elements {
			for _, part := range parts {
				bits, _ := numberOf(part.(*ssa.Const))
				numbers[element] = number{numbers[element].bits | bits, true}
			}
		}
		if text := fmt.Sprint(numbers); !found[text] {
			found[text] = true
			combinations = append(combinations, numbers)
		}
	}
	elements := make([][]ssa.Value, len(values))
	for index, value := range values {
		elements[index] = []ssa.Value{value}
	}
	visit(elements)
	return combinations, unresolved
}

// callers visits the elements once for each call of the function, with the arguments in the place of its
// parameters, so that the arguments of one call stay paired.
func (r *valueResolver) callers(elements [][]ssa.Value, function *ssa.Function, visit func([][]ssa.Value), fail func()) {
	var calls []*callgraph.Edge
	for _, called := range append([]*ssa.Function{function}, r.linkedDeclarations[function]...) {
		if node := r.graph.Nodes[called]; node != nil {
			calls = append(calls, node.In...)
		}
	}
	// A function that lacks callers runs only when reflection calls it, which takes an interface that
	// holds the function or its receiver. A call from a function outside the runnable ones passes nothing.
	if receiver := function.Signature.Recv(); len(calls) == 0 && (receiver == nil && r.conversions.functions[function] ||
		receiver != nil && token.IsExported(function.Name()) && r.conversions.types.At(receiver.Type()) != nil) {
		fail()
		return
	}
	for _, call := range calls {
		if call.Site == nil {
			fail()
			return
		}
		if !r.runnable[call.Caller.Func] || len(call.Site.Block().Instrs) == 0 {
			continue
		}
		common := call.Site.Common()
		passed := common.Args
		if common.IsInvoke() {
			passed = append([]ssa.Value{common.Value}, common.Args...)
		}
		replaced := make([][]ssa.Value, len(elements))
		for element, parts := range elements {
			replaced[element] = slices.Clone(parts)
			for position, part := range parts {
				if parameter, is := part.(*ssa.Parameter); is && parameter.Parent() == function {
					index := slices.Index(function.Params, parameter)
					if index >= len(passed) {
						fail()
						return
					}
					replaced[element][position] = passed[index]
				}
			}
		}
		visit(replaced)
	}
}

// stored returns the values that any function stores in the variable at an address, and whether those are all:
// the address of one that a call or another variable receives takes values that the analysis cannot follow.
func stored(address ssa.Value, visited map[ssa.Value]bool) (values []ssa.Value, complete bool) {
	switch address.(type) {
	case *ssa.Alloc, *ssa.FreeVar:
	default:
		return nil, false
	}
	if visited[address] {
		return nil, true
	}
	visited[address] = true
	complete = true
	add := func(more []ssa.Value, all bool) { values, complete = append(values, more...), complete && all }
	for _, use := range *address.Referrers() {
		switch use := use.(type) {
		case *ssa.Store:
			add([]ssa.Value{use.Val}, use.Val != address)
		case *ssa.UnOp:
			complete = complete && use.Op == token.MUL
		case *ssa.MakeClosure:
			for index, binding := range use.Bindings {
				if binding == address {
					add(stored(use.Fn.(*ssa.Function).FreeVars[index], visited))
				}
			}
		case *ssa.DebugRef:
		default:
			complete = false
		}
	}
	// A captured variable also takes what the function that declares it stores.
	if free, is := address.(*ssa.FreeVar); is {
		closure, declared := free.Parent(), false
		if parent := closure.Parent(); parent != nil {
			for _, block := range parent.Blocks {
				for _, instruction := range block.Instrs {
					if made, is := instruction.(*ssa.MakeClosure); is && made.Fn == closure {
						declared = true
						add(stored(made.Bindings[slices.Index(closure.FreeVars, free)], visited))
					}
				}
			}
		}
		complete = complete && declared
	}
	return values, complete
}

func numberOf(value *ssa.Const) (uint64, bool) {
	basic, isBasic := value.Type().Underlying().(*types.Basic)
	if !isBasic || basic.Info()&types.IsInteger == 0 {
		return 0, false
	}
	if value.Value == nil {
		return 0, true
	}
	if bits, exact := constant.Uint64Val(constant.ToInt(value.Value)); exact {
		return bits, true
	}
	signed, exact := constant.Int64Val(constant.ToInt(value.Value))
	return uint64(signed), exact
}

func (r *valueResolver) describe(value ssa.Value) string {
	function := value.Parent()
	if function == nil {
		return value.String()
	}
	description := fmt.Sprintf("%s %s in %s", strings.TrimPrefix(fmt.Sprintf("%T", value), "*ssa."), value.Name(), function)
	if position := r.program.Fset.Position(value.Pos()); position.IsValid() {
		description += fmt.Sprintf(" at %s:%d", filepath.Base(position.Filename), position.Line)
	}
	return description
}

// addArgumentLines adds to lines the "argument" lines of the call that passes these arguments, numbered as the
// system call's. Where resolve leaves an argument unresolved, the analysis has no full list of its values, so the
// service takes every value, and the line says "unrestricted", apart from the "unresolved" lines of numbers.
func (r *valueResolver) addArgumentLines(lines map[string]bool, call string, arguments []ssa.Value, caller *ssa.Function) {
	for _, group := range allowedArguments[call] {
		var values []ssa.Value
		for _, item := range group {
			if item.index < len(arguments) {
				values = append(values, arguments[item.index])
			}
		}
		combinations, unresolved := [][]number(nil), map[int]string{}
		if len(values) == len(group) {
			combinations, unresolved = r.resolve(values)
		} else {
			for index := range group {
				unresolved[index] = "a call without the argument"
			}
		}
		for index, description := range unresolved {
			lines[fmt.Sprintf("unrestricted %s %s in %s: %s", call, group[index].name, caller, description)] = true
		}
		// A line names the leading arguments that a path knows.
		for _, numbers := range combinations {
			line := "argument " + call
			for index, held := range numbers {
				if !held.known {
					break
				}
				line += fmt.Sprintf(" %s=%d", group[index].name, uint32(held.bits))
			}
			if line != "argument "+call {
				lines[line] = true
			}
		}
	}
}
