package main

import "syscall"

func open(path string) {
	syscall.Open(path, syscall.O_RDONLY, 0)
}

func first() { open("/etc/first") }

func second() { open("/etc/second") }

func main() {
	first()
	second()
}
