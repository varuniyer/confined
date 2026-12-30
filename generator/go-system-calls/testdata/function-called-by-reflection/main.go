// Reflection alone calls parent, the only function of its type.
package main

import (
	"reflect"
	"syscall"
)

type marker struct{}

func parent(marker) { syscall.Getppid() }

func main() {
	reflect.ValueOf(parent).Call([]reflect.Value{reflect.ValueOf(marker{})})
}
