// Reflection alone calls Parent, which it looks up by a constant name, and nothing calls Sync.
package main

import (
	"reflect"
	"syscall"
)

type commands struct{}

func (commands) Parent() { syscall.Getppid() }

func (commands) Sync() { syscall.SyncFileRange(0, 0, 0, 0) }

func main() {
	reflect.ValueOf(commands{}).MethodByName("Parent").Call(nil)
}
