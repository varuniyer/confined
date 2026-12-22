// The llvm-ir-system-calls command prints what LLVM IR files reach from a root function: "syscall" lines
// for system calls with constant numbers, "libc" lines for functions the files only declare, and
// "unresolved" lines. rustc writes a Rust program's file under fat LTO with --emit=llvm-ir.
package main

import (
	"fmt"
	"os"
	"strings"

	"confined/generator/llvmir"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: llvm-ir-system-calls <root function> <file.ll>...")
		os.Exit(2)
	}
	program, err := llvmir.Load(os.Args[2:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "llvm-ir-system-calls:", err)
		os.Exit(1)
	}
	if !program.Defines(os.Args[1]) {
		fmt.Fprintln(os.Stderr, "llvm-ir-system-calls: the files define no function", os.Args[1])
		os.Exit(1)
	}
	lines, reachableCount := program.Operations(os.Args[1])
	fmt.Fprintf(os.Stderr, "reachable functions and globals: %d\n", reachableCount)
	fmt.Println(strings.Join(lines, "\n"))
}
