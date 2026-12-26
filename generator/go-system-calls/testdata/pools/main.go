package main

import (
	"sync"
	"syscall"
)

var named = sync.Pool{New: func() any { return syscall.Getppid() }}

var filled = sync.Pool{New: func() any { return syscall.SyncFileRange(0, 0, 0, 0) }}

func main() {
	named.Get()
	filled.Put(nil)
}
