package main

import (
	"fmt"
	"go/constant"
	"go/token"
	"slices"
	"strings"

	"confined/generator/reachableblocks"
	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/ssa"
)

const poolGet = "(*sync.Pool).Get"

// A target is a function beside the functions bound to its parameters and captured variables at a call, the
// package pool that a call of Get names, and the caller that first reached the function with them.
type target struct {
	function *ssa.Function
	bindings map[ssa.Value]*target
	caller   *target
	pool     *ssa.Global
}

func (t *target) key() string {
	var bound []string
	for value, function := range t.bindings {
		bound = append(bound, fmt.Sprintf("%p=%s", value, function.key()))
	}
	slices.Sort(bound)
	return fmt.Sprintf("%p(%s)%p", t.function, strings.Join(bound, ","), t.pool)
}

// reachableBlocks returns the blocks that the function can run, following one branch of each constant condition.
func reachableBlocks(function *ssa.Function) []*ssa.BasicBlock {
	blocks, _ := reachableblocks.Of(function, func(value ssa.Value) (bool, bool) {
		condition, isConstant := value.(*ssa.Const)
		return isConstant && constant.BoolVal(condition.Value), isConstant
	})
	return blocks
}

// stored returns the values that any function stores in the variable at an address: the one that declares
// the variable and each closure that captures it.
func stored(address ssa.Value, visited map[ssa.Value]bool) []ssa.Value {
	if visited[address] || address.Referrers() == nil {
		return nil
	}
	visited[address] = true
	var values []ssa.Value
	for _, use := range *address.Referrers() {
		switch use := use.(type) {
		case *ssa.Store:
			if use.Addr == address {
				values = append(values, use.Val)
			}
		case *ssa.MakeClosure:
			values = append(values, stored(use.Fn.(*ssa.Function).FreeVars[slices.Index(use.Bindings, address)], visited)...)
		}
	}
	// A closure is made in the function that declares it. The wrapper of a method value has a captured
	// receiver and stands outside every function.
	if free, is := address.(*ssa.FreeVar); is && free.Parent().Parent() != nil {
		closure := free.Parent()
		for _, block := range closure.Parent().Blocks {
			for _, instruction := range block.Instrs {
				if made, is := instruction.(*ssa.MakeClosure); is && made.Fn == closure {
					values = append(values, stored(made.Bindings[slices.Index(closure.FreeVars, free)], visited)...)
				}
			}
		}
	}
	return values
}

// functionOf returns the function that a value has in a caller, or nil where it is undetermined.
func functionOf(value ssa.Value, caller *target) *target {
	switch value := value.(type) {
	case *ssa.Function:
		return &target{function: value}
	case *ssa.MakeClosure:
		closure := &target{function: value.Fn.(*ssa.Function), bindings: map[ssa.Value]*target{}}
		for index, binding := range value.Bindings {
			free := closure.function.FreeVars[index]
			if bound := functionOf(binding, caller); bound != nil {
				closure.bindings[free] = bound
				continue
			}
			// A variable captured by reference is bound to the function stored in it, where one store fills it.
			if stores := stored(binding, map[ssa.Value]bool{}); len(stores) == 1 {
				if bound := functionOf(stores[0], caller); bound != nil {
					closure.bindings[free] = bound
				}
			}
		}
		return closure
	case *ssa.ChangeType:
		return functionOf(value.X, caller)
	case *ssa.UnOp:
		if free, is := value.X.(*ssa.FreeVar); is && value.Op == token.MUL {
			return caller.bindings[free]
		}
		return nil
	}
	return caller.bindings[value]
}

// reach returns each function that the roots can call, mapped to a shortest chain of calls to it.
// A call of a function value follows the value that this chain passed, and elsewhere the call graph.
func reach(graph *callgraph.Graph, roots []*ssa.Function) (map[*ssa.Function]*target, error) {
	// A pool's New function that the program uses nowhere else runs only in a Get of that pool, where the program
	// uses that package pool for Get, Put, and filling New alone.
	uses, filled, shared := map[*ssa.Function]int{}, map[*ssa.Function]*ssa.Global{}, map[*ssa.Global]bool{}
	for function := range graph.Nodes {
		for _, block := range function.Blocks {
			for _, instruction := range block.Instrs {
				for _, operand := range instruction.Operands(nil) {
					switch value := (*operand).(type) {
					case *ssa.Function:
						uses[value]++
					case *ssa.Global:
						switch use := instruction.(type) {
						case ssa.CallInstruction:
							callee := use.Common().StaticCallee()
							if callee != nil && (callee.String() == poolGet || callee.String() == "(*sync.Pool).Put") && operand == &use.Common().Args[0] {
								continue
							}
						// A composite literal fills New in a local variable, which one store then copies to the package pool.
						case *ssa.Store:
							if load, is := use.Val.(*ssa.UnOp); is && use.Addr == value {
								if literal, is := load.X.(*ssa.Alloc); is && value.Type().String() == "*sync.Pool" &&
									!slices.ContainsFunc(*literal.Referrers(), func(referrer ssa.Instruction) bool {
										field, is := referrer.(*ssa.FieldAddr)
										if !is {
											return referrer != load
										}
										return slices.ContainsFunc(*field.Referrers(), func(filling ssa.Instruction) bool {
											store, is := filling.(*ssa.Store)
											if is {
												var function *ssa.Function
												if function, is = store.Val.(*ssa.Function); is {
													filled[function] = value
												}
											}
											return !is
										})
									}) {
									continue
								}
							}
						}
						shared[value] = true
					}
				}
			}
		}
	}
	chains, seen := map[*ssa.Function]*target{}, map[string]bool{}
	var queue []*target
	add := func(next *target, caller *target) {
		next.caller = caller
		if _, known := chains[next.function]; !known {
			chains[next.function] = next
		}
		if key := next.key(); !seen[key] {
			seen[key] = true
			queue = append(queue, next)
		}
	}
	for _, root := range roots {
		add(&target{function: root}, nil)
	}
	for ; len(queue) > 0; queue = queue[1:] {
		if len(seen) > 200_000 {
			return nil, fmt.Errorf("the program passes functions in more than 200000 ways")
		}
		current := queue[0]
		sites := map[ssa.CallInstruction][]*ssa.Function{}
		if node := graph.Nodes[current.function]; node != nil {
			for _, edge := range node.Out {
				sites[edge.Site] = append(sites[edge.Site], edge.Callee.Func)
			}
		}
		for _, block := range reachableBlocks(current.function) {
			for _, instruction := range block.Instrs {
				call, isCall := instruction.(ssa.CallInstruction)
				if !isCall {
					continue
				}
				common := call.Common()
				var called []*target
				if bound := functionOf(common.Value, current); bound != nil && !common.IsInvoke() {
					called = []*target{bound}
				} else {
					for _, function := range sites[call] {
						pool, only := filled[function]
						if current.function.String() == poolGet && only && uses[function] == 1 && !shared[pool] && pool != current.pool {
							continue
						}
						called = append(called, &target{function: function})
					}
				}
				arguments := common.Args
				if common.IsInvoke() {
					arguments = append([]ssa.Value{common.Value}, arguments...)
				}
				for _, next := range called {
					entered := &target{function: next.function, bindings: map[ssa.Value]*target{}}
					for value, bound := range next.bindings {
						entered.bindings[value] = bound
					}
					for index, argument := range arguments {
						if bound := functionOf(argument, current); bound != nil && index < len(next.function.Params) {
							entered.bindings[next.function.Params[index]] = bound
						}
					}
					if next.function.String() == poolGet {
						entered.pool, _ = arguments[0].(*ssa.Global)
					}
					add(entered, current)
				}
			}
		}
	}
	return chains, nil
}

// callChain names the functions through which main or init reaches a function, ending with that function.
func callChain(reached *target) []string {
	var names []string
	for ; reached != nil; reached = reached.caller {
		names = append(names, reached.function.String())
	}
	slices.Reverse(names)
	return names
}

// chain states the calls through which main or init reaches a function.
func chain(reached *target) string {
	return ", reached through " + strings.Join(callChain(reached), " > ")
}
