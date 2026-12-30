// Reflection reads the function out of an exported field, and the program calls what reflection read. Only that
// function has its type.
package main

import (
	"reflect"
	"syscall"
)

type marker struct{}

type holder struct{ Held func(marker) }

func parent(marker) { syscall.Getppid() }

func main() {
	reflect.ValueOf(holder{parent}).Field(0).Interface().(func(marker))(marker{})
}
