package systemcallnames

import (
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// IsRaw reports whether the function makes the system call whose number its caller passes as its first argument.
func IsRaw(function *ssa.Function) bool {
	return function.Pkg != nil &&
		slices.Contains([]string{"golang.org/x/sys/unix", "internal/runtime/syscall", "internal/runtime/syscall/linux", "syscall"}, function.Pkg.Pkg.Path()) &&
		slices.Contains([]string{"AllThreadsSyscall", "AllThreadsSyscall6", "RawSyscall", "RawSyscall6", "RawSyscallNoError",
			"Syscall", "Syscall6", "SyscallNoError", "rawSyscallNoError", "rawVforkSyscall"}, function.Name())
}

// ByNumber maps the number of each system call that the program's packages name to the first of its SYS_ names
// in sorted order.
func ByNumber(program *ssa.Program) map[int64]string {
	systemCallNames := map[int64]string{}
	for _, loadedPackage := range program.AllPackages() {
		if path := loadedPackage.Pkg.Path(); path != "syscall" && path != "golang.org/x/sys/unix" {
			continue
		}
		scope := loadedPackage.Pkg.Scope()
		for _, name := range scope.Names() {
			if declared, is := scope.Lookup(name).(*types.Const); is && strings.HasPrefix(name, "SYS_") {
				if number, exact := constant.Int64Val(declared.Val()); exact {
					if existingName, named := systemCallNames[number]; !named || name < existingName {
						systemCallNames[number] = name
					}
				}
			}
		}
	}
	return systemCallNames
}

// LowercaseName returns the name that allowed_arguments and the architecture's number table give a system call, from its
// SYS_ constant or that name itself.
func LowercaseName(constantName string) string {
	return strings.ToLower(strings.TrimPrefix(constantName, "SYS_"))
}

// Stores returns every store to a package variable, or to an element of the slice that it holds.
func Stores(functions map[*ssa.Function]bool) map[*ssa.Global][]*ssa.Store {
	stores := map[*ssa.Global][]*ssa.Store{}
	for function := range functions {
		for _, block := range function.Blocks {
			for _, instruction := range block.Instrs {
				store, isStore := instruction.(*ssa.Store)
				if !isStore {
					continue
				}
				address := store.Addr
				if element, isElement := address.(*ssa.IndexAddr); isElement {
					if elementLoad, isLoad := element.X.(*ssa.UnOp); isLoad && elementLoad.Op == token.MUL {
						address = elementLoad.X
					}
				}
				if global, isGlobal := address.(*ssa.Global); isGlobal {
					stores[global] = append(stores[global], store)
				}
			}
		}
	}
	return stores
}

// Number returns the value that a system call's number holds. A package variable with one store holds that
// store's value, as syscall's fcntl64Syscall does.
func Number(number ssa.Value, stores map[*ssa.Global][]*ssa.Store) ssa.Value {
	if load, isLoad := number.(*ssa.UnOp); isLoad && load.Op == token.MUL {
		if global, isGlobal := load.X.(*ssa.Global); isGlobal && len(stores[global]) == 1 && stores[global][0].Addr == global {
			return stores[global][0].Val
		}
	}
	return number
}
