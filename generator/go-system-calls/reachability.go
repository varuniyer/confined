package main

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"maps"
	"slices"

	"confined/generator/packagepools"
	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/callgraph/rta"
	"golang.org/x/tools/go/callgraph/vta"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/types/typeutil"
)

// A reachability holds the functions that the roots reach and the calls between them. unfollowed holds each
// function that reflection, assembly, or a value that VTA loses can call, whose arguments are therefore unknown.
type reachability struct {
	program    *ssa.Program
	graph      *callgraph.Graph
	runnable   map[*ssa.Function]bool
	unfollowed map[*ssa.Function]bool
	unvisited  []*ssa.Function
	interfaceValues
	functionValues
	reflectLookups
}

// In interfaceValues, runtimeTypes maps each type that an interface can hold to whether reflection reads its
// values, and implementations holds those with methods. interfaceCalls maps an interface type to its *interfaceUse.
type interfaceValues struct {
	runtimeTypes    typeutil.Map
	implementations []types.Type
	interfaceCalls  typeutil.Map
}

// In functionValues, held maps a function type to the functions that the runnable functions hold as values, and
// unfollowedTypes holds the types of memory whose values the analysis cannot follow.
type functionValues struct {
	held            typeutil.Map
	unfollowedTypes typeutil.Map
}

// In reflectLookups, lookedUpMethods holds the names that reflect's method lookups take. everyMethodLookedUp is
// true once a lookup takes a computed name or an index, and everyFieldRead once reflect.NewAt is reached, which
// reads memory at an address of the program's choice.
type reflectLookups struct {
	lookedUpMethods     map[string]bool
	everyMethodLookedUp bool
	everyFieldRead      bool
}

// methodLookups names the methods of reflect that look a method up by its name or its index.
var methodLookups = []string{"Method", "MethodByName"}

// An interfaceUse holds the reached calls of an interface type's methods and the runtime types that implement it.
type interfaceUse struct {
	sites           []ssa.CallInstruction
	implementations []types.Type
}

// runnableFunctions returns the reachability of the roots. It repeats VTA over the functions that the last
// round reached, because a function that leaves them takes its values with it, and because emptying the New
// function of an untaken pool can leave another pool untaken.
func runnableFunctions(program *ssa.Program, roots []*ssa.Function, linked map[*ssa.Function]*ssa.Function, shared []*ssa.Global,
	blocks []*assemblyBlock, newFunctions map[*ssa.Function]*ssa.Global) *reachability {
	// VTA knows the calls of the functions that RTA reaches alone, so RTA also starts from every function that
	// the rules below reach without a call in the graph.
	assembly, reachedByRules := map[*ssa.Function][]*ssa.Function{}, slices.Collect(maps.Values(linked))
	for _, block := range blocks {
		if block.function == nil {
			roots = append(roots, block.named...)
		} else {
			assembly[block.function] = append(assembly[block.function], block.named...)
			reachedByRules = append(reachedByRules, block.named...)
		}
	}
	for {
		initial := rta.Analyze(slices.Concat(roots, reachedByRules), true)
		graph, analyzed := initial.CallGraph, map[*ssa.Function]bool{}
		for function := range initial.Reachable {
			analyzed[function] = true
		}
		for restart := false; !restart; {
			// A call of a //go:linkname declaration passes its arguments to the function that the declaration stands for.
			for function := range analyzed {
				for _, block := range function.Blocks {
					for _, instruction := range block.Instrs {
						if call, isCall := instruction.(ssa.CallInstruction); isCall {
							if target := linked[call.Common().StaticCallee()]; target != nil {
								callgraph.AddEdge(graph.CreateNode(function), call, graph.CreateNode(target))
							}
						}
					}
				}
			}
			graph = vta.CallGraph(analyzed, graph)
			r := &reachability{program: program, graph: graph, runnable: map[*ssa.Function]bool{}, unfollowed: map[*ssa.Function]bool{},
				reflectLookups: reflectLookups{lookedUpMethods: map[string]bool{}}}
			for _, root := range roots {
				r.reach(root)
			}
			// The graph holds a variable that a //go:linkname shares as two variables, so a function stored in one is lost to the other.
			for _, variable := range shared {
				r.reachMemory(variable.Type())
			}
			taken := map[ssa.Value]bool{}
			for len(r.unvisited) > 0 {
				function := r.unvisited[len(r.unvisited)-1]
				r.unvisited = r.unvisited[:len(r.unvisited)-1]
				r.reach(linked[function])
				for _, named := range assembly[function] {
					r.reachUnfollowed(named)
				}
				if function.String() == "reflect.NewAt" {
					r.everyFieldRead = true
					for _, known := range r.runtimeTypes.Keys() {
						r.addRuntimeType(known, true)
					}
				}
				for _, block := range function.Blocks {
					for _, instruction := range block.Instrs {
						operands := instruction.Operands(nil)
						switch instruction := instruction.(type) {
						case ssa.CallInstruction:
							call := instruction.Common()
							callee := call.StaticCallee()
							// The linker knows reflect's method lookups by their name and type. A lookup by a constant name
							// keeps the methods of that name, and any other lookup keeps every exported method, of each
							// runtime type. reflect's own Method and MethodByName pass a lookup on, so their callers count.
							method := call.Method
							if callee != nil {
								method, _ = callee.Object().(*types.Func)
							}
							if method != nil && slices.Contains(methodLookups, method.Name()) {
								signature := method.Signature()
								if signature.Recv() != nil && signature.Params().Len() == 1 && signature.Results().Len() > 0 &&
									slices.Contains([]string{"reflect.Method", "reflect.Value"}, signature.Results().At(0).Type().String()) &&
									!(function.Pkg != nil && function.Pkg.Pkg.Path() == "reflect" && slices.Contains(methodLookups, function.Name())) {
									if name, isConstant := call.Args[len(call.Args)-1].(*ssa.Const); isConstant && name.Value != nil && name.Value.Kind() == constant.String {
										r.lookedUpMethods[constant.StringVal(name.Value)] = true
									} else {
										r.everyMethodLookedUp = true
									}
									for _, implementation := range r.implementations {
										r.reachLookedUpMethods(implementation)
									}
								}
							}
							// An interface call reaches the method of each runtime type that implements the interface.
							if call.IsInvoke() {
								use, known := r.interfaceCalls.At(call.Value.Type()).(*interfaceUse)
								if !known {
									use = &interfaceUse{}
									r.interfaceCalls.Set(call.Value.Type(), use)
									for _, implementation := range r.implementations {
										if types.Implements(implementation, call.Value.Type().Underlying().(*types.Interface)) {
											use.implementations = append(use.implementations, implementation)
										}
									}
								}
								use.sites = append(use.sites, instruction)
								for _, implementation := range use.implementations {
									r.callMethod(instruction, implementation)
								}
								break
							}
							// The first operand is the function that the instruction calls.
							operands = operands[1:]
							// unsafe.Slice and unsafe.SliceData move a function between a pointer and a slice outside the graph's values.
							if builtin, isBuiltin := call.Value.(*ssa.Builtin); isBuiltin && slices.Contains([]string{"Slice", "SliceData"}, builtin.Name()) {
								for _, argument := range call.Args {
									r.reachMemory(argument.Type())
								}
							}
							if callee == nil {
								break
							}
							r.reach(callee)
							if callee.String() == packagepools.Get {
								taken[call.Args[0]] = true
							}
							// Assembly can call a function that it takes as an argument: the function itself where the
							// argument names it, and otherwise every held function of the argument's type.
							if declaration, isDeclaration := callee.Syntax().(*ast.FuncDecl); isDeclaration && declaration.Body == nil && linked[callee] == nil {
								for _, argument := range call.Args {
									switch argument := argument.(type) {
									case *ssa.Function:
										r.reachUnfollowed(argument)
									case *ssa.MakeClosure:
										r.reachUnfollowed(argument.Fn.(*ssa.Function))
									default:
										r.reachMemory(argument.Type())
									}
								}
							}
						case *ssa.MakeInterface:
							r.addRuntimeType(instruction.X.Type(), true)
						case *ssa.Convert:
							// Memory that the program reaches through an unsafe.Pointer can hold a function under another type.
							from, to := instruction.X.Type().Underlying(), instruction.Type().Underlying()
							for _, pair := range [][2]types.Type{{from, to}, {to, from}} {
								pointer, isPointer := pair[0].(*types.Pointer)
								if basic, isBasic := pair[1].(*types.Basic); isPointer && isBasic && basic.Kind() == types.UnsafePointer {
									r.reachMemory(pointer.Elem())
								}
							}
						}
						for _, operand := range operands {
							held, isFunction := (*operand).(*ssa.Function)
							if !isFunction {
								continue
							}
							functions, _ := r.held.At(held.Signature).([]*ssa.Function)
							if slices.Contains(functions, held) {
								continue
							}
							r.held.Set(held.Signature, append(functions, held))
							// Only assembly and the runtime call a function without a body that the program holds.
							if r.unfollowedTypes.At(held.Signature) != nil || len(held.Blocks) == 0 {
								r.reachUnfollowed(held)
							}
						}
					}
				}
				if node := graph.Nodes[function]; node != nil {
					for _, edge := range node.Out {
						if !edge.Site.Common().IsInvoke() {
							r.reach(edge.Callee.Func)
						}
					}
				}
			}
			emptied := false
			for function, pool := range newFunctions {
				if !taken[pool] && function.Blocks != nil {
					function.Blocks, emptied = nil, true
				}
			}
			for function := range r.runnable {
				if !analyzed[function] {
					reachedByRules, restart = append(reachedByRules, function), true
				}
			}
			if !restart && !emptied && len(r.runnable) == len(analyzed) {
				return r
			}
			analyzed = r.runnable
		}
	}
}

// reachUnfollowed reaches a function through a call that the graph lacks.
func (r *reachability) reachUnfollowed(function *ssa.Function) {
	if function != nil {
		r.unfollowed[function] = true
		r.reach(function)
	}
}

func (r *reachability) reach(function *ssa.Function) {
	if function == nil {
		return
	}
	if !r.runnable[function] {
		r.runnable[function] = true
		r.unvisited = append(r.unvisited, function)
	}
}

// reachMemory takes the type of memory whose contents the analysis cannot follow. Each function type that the
// memory holds, in place or behind a pointer, a slice, a map, or a channel, can then hold any held function of
// that type, because the memory can be another type's under this one.
func (r *reachability) reachMemory(memory types.Type) {
	if r.unfollowedTypes.At(memory) != nil {
		return
	}
	r.unfollowedTypes.Set(memory, true)
	switch memory := types.Unalias(memory).(type) {
	case *types.Named:
		r.reachMemory(memory.Underlying())
	case *types.Signature:
		functions, _ := r.held.At(memory).([]*ssa.Function)
		for _, function := range functions {
			r.reachUnfollowed(function)
		}
	case *types.Struct:
		for field := range memory.Fields() {
			r.reachMemory(field.Type())
		}
	case *types.Map:
		r.reachMemory(memory.Key())
		r.reachMemory(memory.Elem())
	case interface{ Elem() types.Type }:
		r.reachMemory(memory.Elem())
	}
}

// reachLookedUpMethods reaches the methods of the runtime type that reflect's lookups keep. Reflection calls
// such a method and reads its results.
func (r *reachability) reachLookedUpMethods(implementation types.Type) {
	for method := range r.program.MethodSets.MethodSet(implementation).Methods() {
		if r.everyMethodLookedUp && token.IsExported(method.Obj().Name()) || r.lookedUpMethods[method.Obj().Name()] {
			r.reachUnfollowed(r.program.MethodValue(method))
			r.addRuntimeType(method.Type().(*types.Signature).Results(), true)
		}
	}
}

func (r *reachability) callMethod(site ssa.CallInstruction, implementation types.Type) {
	call := site.Common()
	method := r.program.LookupMethod(implementation, call.Method.Pkg(), call.Method.Name())
	r.reach(method)
	caller := r.graph.CreateNode(site.Parent())
	if !slices.ContainsFunc(caller.Out, func(edge *callgraph.Edge) bool { return edge.Site == site && edge.Callee.Func == method }) {
		callgraph.AddEdge(caller, site, r.graph.CreateNode(method))
	}
}

// addRuntimeType records a type that an interface can hold: one that a reached function converts to an interface,
// or one that reflection derives from such a type, as the linker keeps the types that a kept type names.
// readable says that reflection also reads a value of the type, so the analysis cannot follow a function there.
func (r *reachability) addRuntimeType(runtimeType types.Type, readable bool) {
	runtimeType = types.Unalias(runtimeType)
	readable = readable || r.everyFieldRead
	wasReadable, known := r.runtimeTypes.At(runtimeType).(bool)
	if known && (wasReadable || !readable) {
		return
	}
	r.runtimeTypes.Set(runtimeType, readable)
	methods := r.program.MethodSets.MethodSet(runtimeType)
	if !known && !types.IsInterface(runtimeType) && methods.Len() > 0 {
		r.implementations = append(r.implementations, runtimeType)
		r.reachLookedUpMethods(runtimeType)
		r.interfaceCalls.Iterate(func(called types.Type, use any) {
			if types.Implements(runtimeType, called.Underlying().(*types.Interface)) {
				use := use.(*interfaceUse)
				use.implementations = append(use.implementations, runtimeType)
				for _, site := range use.sites {
					r.callMethod(site, runtimeType)
				}
			}
		})
	}
	for method := range methods.Methods() {
		signature := method.Type().(*types.Signature)
		r.addRuntimeType(signature.Params(), false)
		r.addRuntimeType(signature.Results(), false)
	}
	switch runtimeType := runtimeType.(type) {
	case *types.Pointer:
		r.addRuntimeType(runtimeType.Elem(), readable)
	case *types.Slice:
		r.addRuntimeType(runtimeType.Elem(), readable)
	case *types.Array:
		r.addRuntimeType(runtimeType.Elem(), readable)
	case *types.Chan:
		r.addRuntimeType(runtimeType.Elem(), readable)
	case *types.Map:
		r.addRuntimeType(runtimeType.Key(), readable)
		r.addRuntimeType(runtimeType.Elem(), readable)
	case *types.Signature:
		// Reflection that calls a function it read also reads the results.
		if readable {
			r.reachMemory(runtimeType)
		}
		r.addRuntimeType(runtimeType.Params(), false)
		r.addRuntimeType(runtimeType.Results(), readable)
	case *types.Named:
		r.addRuntimeType(types.NewPointer(runtimeType), readable)
		r.addRuntimeType(runtimeType.Underlying(), readable)
	case *types.Struct:
		// Reflection refuses to hand out the value of an unexported field.
		for field := range runtimeType.Fields() {
			r.addRuntimeType(field.Type(), readable && field.Exported())
		}
	case *types.Tuple:
		for variable := range runtimeType.Variables() {
			r.addRuntimeType(variable.Type(), readable)
		}
	}
}
