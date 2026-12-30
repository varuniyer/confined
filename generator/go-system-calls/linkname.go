package main

import (
	"strings"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
)

// inRuntime reports whether the package belongs to the runtime.
func inRuntime(path string) bool {
	return path == "runtime" || strings.HasPrefix(path, "internal/runtime/")
}

// linkedFunctions returns the function that each bodiless declaration stands for under a //go:linkname in either
// file. given holds each function of the runtime that its own file gives to a declaration outside the runtime,
// and shared the variables that a //go:linkname makes one, whose two declarations can differ in type.
func linkedFunctions(program *ssa.Program, loaded []*packages.Package) (linked map[*ssa.Function]*ssa.Function, given map[*ssa.Function]bool, shared []*ssa.Global) {
	linked, given = map[*ssa.Function]*ssa.Function{}, map[*ssa.Function]bool{}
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
					if dot < 0 {
						continue
					}
					otherPackage := program.ImportedPackage(fields[2][:dot])
					if variable := local.Var(fields[1]); variable != nil && otherPackage != nil {
						if other := otherPackage.Var(fields[2][dot+1:]); other != nil && other != variable {
							shared = append(shared, variable, other)
						}
					}
					named := local.Func(fields[1])
					if named == nil {
						continue
					}
					if len(named.Blocks) > 0 && inRuntime(visited.PkgPath) && !inRuntime(fields[2][:dot]) {
						given[named] = true
					}
					if otherPackage != nil {
						if other := otherPackage.Func(fields[2][dot+1:]); other != nil && other != named {
							if len(named.Blocks) == 0 {
								linked[named] = other
							} else if len(other.Blocks) == 0 {
								linked[other] = named
							}
						}
					}
				}
			}
		}
	})
	return linked, given, shared
}
