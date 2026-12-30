// Reflection alone calls the type's method, which it looks up by an index that the run chooses.
package main

import (
	"os"
	"reflect"
	"syscall"
)

type commands struct{}

func (commands) Parent() { syscall.Getppid() }

func main() {
	reflect.ValueOf(commands{}).Method(len(os.Args) - 1).Call(nil)
}
