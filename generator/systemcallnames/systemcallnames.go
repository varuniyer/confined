// Package systemcallnames reads the system call numbers that the standard library's syscall package and
// golang.org/x/sys/unix name for Linux on one architecture.
package systemcallnames

import (
	"fmt"
	"go/constant"
	"go/types"
	"os"
	"strings"

	"golang.org/x/tools/go/packages"
)

// Numbers returns, for each of the two packages by its import path, the value of each SYS_ constant under
// the constant's name without SYS_ and in lower case.
func Numbers(architecture string) (map[string]map[string]int64, error) {
	loaded, err := packages.Load(&packages.Config{
		Mode: packages.NeedName | packages.NeedTypes | packages.NeedImports | packages.NeedDeps | packages.NeedSyntax | packages.NeedTypesInfo,
		Env:  append(os.Environ(), "GOOS=linux", "GOARCH="+architecture),
	}, "syscall", "golang.org/x/sys/unix")
	if err != nil || packages.PrintErrors(loaded) > 0 || len(loaded) != 2 {
		return nil, fmt.Errorf("the system call numbers of %s did not load: %v", architecture, err)
	}
	packageNumbers := map[string]map[string]int64{}
	for _, loadedPackage := range loaded {
		packageNumbers[loadedPackage.PkgPath] = map[string]int64{}
		scope := loadedPackage.Types.Scope()
		for _, constantName := range scope.Names() {
			name, isSystemCall := strings.CutPrefix(constantName, "SYS_")
			declared, isConstant := scope.Lookup(constantName).(*types.Const)
			if !isSystemCall || !isConstant {
				continue
			}
			systemCallNumber, exact := constant.Int64Val(declared.Val())
			if !exact {
				return nil, fmt.Errorf("%s.%s of %s is no int64", loadedPackage.PkgPath, constantName, architecture)
			}
			packageNumbers[loadedPackage.PkgPath][strings.ToLower(name)] = systemCallNumber
		}
	}
	return packageNumbers, nil
}
