// Package reachableblocks finds the blocks of a function that can run, given the conditions of branches that
// a caller can decide before the program runs.
package reachableblocks

import (
	"slices"

	"golang.org/x/tools/go/ssa"
)

// Of returns the blocks that the function can run, and the successors that each of them can continue with.
// Where decide decides a branch's condition, the block continues with the successor that the condition selects.
func Of(function *ssa.Function, decide func(ssa.Value) (holds, decided bool)) ([]*ssa.BasicBlock, map[*ssa.BasicBlock][]*ssa.BasicBlock) {
	if len(function.Blocks) == 0 {
		return nil, nil
	}
	blocks := []*ssa.BasicBlock{function.Blocks[0]}
	if function.Recover != nil {
		blocks = append(blocks, function.Recover)
	}
	successors := map[*ssa.BasicBlock][]*ssa.BasicBlock{}
	for next := 0; next < len(blocks); next++ {
		block := blocks[next]
		successors[block] = block.Succs
		if branch, isBranch := block.Instrs[len(block.Instrs)-1].(*ssa.If); isBranch {
			if holds, decided := decide(branch.Cond); decided && holds {
				successors[block] = block.Succs[:1]
			} else if decided {
				successors[block] = block.Succs[1:]
			}
		}
		for _, successor := range successors[block] {
			if !slices.Contains(blocks, successor) {
				blocks = append(blocks, successor)
			}
		}
	}
	return blocks, successors
}
