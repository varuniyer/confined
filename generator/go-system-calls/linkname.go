package main

import (
	"strings"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
)

// linkedFunctions returns the function that each bodiless declaration with a //go:linkname target stands for.
func linkedFunctions(program *ssa.Program, loaded []*packages.Package) map[*ssa.Function]*ssa.Function {
	linked := map[*ssa.Function]*ssa.Function{}
	packages.Visit(loaded, nil, func(visited *packages.Package) {
		local := program.Package(visited.Types)
		for _, file := range visited.Syntax {
			for _, group := range file.Comments {
				for _, comment := range group.List {
					fields := strings.Fields(comment.Text)
					if local == nil || len(fields) != 3 || fields[0] != "//go:linkname" {
						continue
					}
					dot := strings.LastIndex(fields[2], ".")
					declaration := local.Func(fields[1])
					if declaration == nil || len(declaration.Blocks) > 0 || dot < 0 {
						continue
					}
					if targetPackage := program.ImportedPackage(fields[2][:dot]); targetPackage != nil {
						if target := targetPackage.Func(fields[2][dot+1:]); target != nil && target != declaration {
							linked[declaration] = target
						}
					}
				}
			}
		}
	})
	return linked
}
