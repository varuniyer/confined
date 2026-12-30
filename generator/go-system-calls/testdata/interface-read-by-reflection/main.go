// The program converts the holder's address alone to an interface, and reflection reads the caller out of the
// holder.
package main

import (
	"reflect"
	"syscall"
)

type caller interface{ call() }

type parent struct{}

func (parent) call() { syscall.Getppid() }

type holder struct{ Held parent }

func main() {
	reflect.ValueOf(&holder{}).Elem().Field(0).Interface().(caller).call()
}
