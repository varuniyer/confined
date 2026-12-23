// The program opens a path held in a variable that a closure captures and changes.
package main

import "syscall"

func main() {
	path := "/etc/first"
	open := func() {
		syscall.Open(path, syscall.O_RDONLY, 0)
	}
	open()
	path = "/etc/second"
	open()
}
