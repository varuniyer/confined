// The libc-functions command prints a "row" line for each function of a libc's LLVM IR and assembly files:
// the function's name, the numbers of the system calls it reaches, a "needs:" or "weak:" field for each
// function the files only declare, and "unresolved" when it reaches a system call with a variable number.
package main

import (
	"fmt"
	"os"
	"strings"

	"confined/generator/llvmir"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: libc-functions <file.ll or file.s>...")
		os.Exit(2)
	}
	program, err := llvmir.Load(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "libc-functions:", err)
		os.Exit(1)
	}
	fmt.Println("architecture", program.Architecture)
	for _, name := range program.Functions() {
		fields := []string{"row", name}
		lines, _ := program.Operations(name)
		isUnresolved := false
		for _, line := range lines {
			if systemCallNumber, isSystemCall := strings.CutPrefix(line, "syscall "); isSystemCall {
				fields = append(fields, systemCallNumber)
			} else if declared, isDeclared := strings.CutPrefix(line, "libc "); isDeclared {
				fields = append(fields, "needs:"+declared)
			} else if weak, isWeak := strings.CutPrefix(line, "weak "); isWeak {
				fields = append(fields, "weak:"+weak)
			} else {
				isUnresolved = true
			}
		}
		if isUnresolved {
			fields = append(fields, "unresolved")
		}
		fmt.Println(strings.Join(fields, " "))
	}
}
