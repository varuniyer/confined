// Package packagepools finds the New functions that only a Get of one package-level sync.Pool can call.
package packagepools

import (
	"slices"

	"golang.org/x/tools/go/ssa"
)

// Get is the name of the method through which a pool calls its New function.
const Get = "(*sync.Pool).Get"

// NewFunctions returns, for each New function that only one pool's Get can call, that pool. Such a function
// only fills the pool's New, and the program uses the pool only for Get, Put, and that filling.
func NewFunctions(functions map[*ssa.Function]bool) map[*ssa.Function]*ssa.Global {
	uses, filled, shared := map[*ssa.Function]int{}, map[*ssa.Function]*ssa.Global{}, map[*ssa.Global]bool{}
	for function := range functions {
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
							if callee != nil && (callee.String() == Get || callee.String() == "(*sync.Pool).Put") && operand == &use.Common().Args[0] {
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
	for function, pool := range filled {
		if uses[function] != 1 || shared[pool] {
			delete(filled, function)
		}
	}
	return filled
}
