package main

import (
	"go/constant"
	"go/token"
	"slices"

	"confined/generator/reachableblocks"
	"golang.org/x/tools/go/ssa"
)

func isArgs(address ssa.Value) bool {
	global, isGlobal := address.(*ssa.Global)
	return isGlobal && global.Pkg.Pkg.Path() == "os" && global.Name() == "Args"
}

// removeUntakenBranches empties each block that a run whose os.Args[1:] starts with the arguments skips, because
// a comparison of one of them with a constant decides the branch. A program that writes os.Args keeps every block.
func removeUntakenBranches(functions map[*ssa.Function]bool, stores map[*ssa.Global][]*ssa.Store, arguments []string) {
	for global, written := range stores {
		if isArgs(global) && slices.ContainsFunc(written, func(store *ssa.Store) bool { return store.Parent().Pkg != global.Pkg }) {
			return
		}
	}
	for function := range functions {
		blocks, successors := reachableblocks.Of(function, func(condition ssa.Value) (holds, decided bool) {
			// A decided condition compares os.Args[i], for i among the start arguments, with a constant.
			comparison, isComparison := condition.(*ssa.BinOp)
			if !isComparison || comparison.Op != token.EQL && comparison.Op != token.NEQ {
				return false, false
			}
			compared, isConstant := comparison.Y.(*ssa.Const)
			element, isLoad := comparison.X.(*ssa.UnOp)
			if !isConstant || !isLoad || element.Op != token.MUL {
				return false, false
			}
			address, isElement := element.X.(*ssa.IndexAddr)
			if !isElement {
				return false, false
			}
			slice, isLoad := address.X.(*ssa.UnOp)
			if !isLoad || slice.Op != token.MUL || !isArgs(slice.X) {
				return false, false
			}
			index, isConstant := address.Index.(*ssa.Const)
			if !isConstant || index.Int64() < 1 || index.Int64() > int64(len(arguments)) {
				return false, false
			}
			return (arguments[index.Int64()-1] == constant.StringVal(compared.Value)) == (comparison.Op == token.EQL), true
		})
		for _, block := range function.Blocks {
			if !slices.Contains(blocks, block) {
				block.Instrs = nil
				continue
			}
			// A value that arrives along an untaken edge of a phi can be a function, which the call graph would
			// otherwise hold as one that the program takes.
			for _, instruction := range block.Instrs {
				if phi, isPhi := instruction.(*ssa.Phi); isPhi {
					for edge, predecessor := range block.Preds {
						if !slices.Contains(successors[predecessor], block) {
							phi.Edges[edge] = ssa.NewConst(nil, phi.Type())
						}
					}
				}
			}
		}
	}
}
