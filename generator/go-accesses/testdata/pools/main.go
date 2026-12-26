// The program takes from one pool by name and from another through a pointer, and only fills a third.
package main

import (
	"sync"
	"syscall"
)

func open(path string) any {
	syscall.Open(path, syscall.O_RDONLY, 0)
	return nil
}

var named = sync.Pool{New: func() any { return open("/etc/named") }}

var pointed = sync.Pool{New: func() any { return open("/etc/pointed") }}

var filled = sync.Pool{New: func() any { return open("/etc/filled") }}

func take(pool *sync.Pool) { pool.Get() }

func main() {
	named.Get()
	take(&pointed)
	filled.Put(nil)
}
