// The reaper command takes the init's place as PID 1 once the init has dropped its privileges. It reaps
// every child and copies each output to standard error. It ends when a child that ends the init when it exits
// ends, and the kernel panics when PID 1 ends.
package main

import (
	"confined/init/relay"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

func main() {
	var logLock sync.Mutex
	logLine := func(name, line string) {
		logLock.Lock()
		fmt.Fprintf(os.Stderr, "confined: %s: %s\n", name, line)
		logLock.Unlock()
	}
	childrenThatEndInitWhenExited := map[int]string{}
	// relayed holds, for each name, a channel that closes at the end of each output of that name.
	relayed := map[string][]chan struct{}{}
	for _, argument := range os.Args[1:] {
		kind, numberAndName, _ := strings.Cut(argument, ":")
		text, name, _ := strings.Cut(numberAndName, ":")
		argumentNumber, err := strconv.Atoi(text)
		switch {
		case err == nil && kind == "child":
			childrenThatEndInitWhenExited[argumentNumber] = name
		case err == nil && kind == "output":
			ended := make(chan struct{})
			relayed[name] = append(relayed[name], ended)
			go func() {
				relay.Lines(os.NewFile(uintptr(argumentNumber), name), name, true, logLine)
				close(ended)
			}()
		default:
			fmt.Fprintln(os.Stderr, "usage: reaper <child:<pid>:<name>|output:<descriptor>:<name>>...")
			os.Exit(2)
		}
	}
	for {
		var status syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &status, 0, nil)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			logLine("reaper", "waiting for a child: "+err.Error())
			break
		}
		if name, listed := childrenThatEndInitWhenExited[pid]; listed {
			// The child's last lines explain its end. The wait stops after a second, because a process that
			// still runs can hold an output of this name open.
			bound := time.After(time.Second)
		outputs:
			for _, ended := range relayed[name] {
				select {
				case <-ended:
				case <-bound:
					break outputs
				}
			}
			logLine(name, fmt.Sprintf("ended with status %d", status.ExitStatus()))
			break
		}
	}
	// A panic writes no file data, so the reaper writes what the services left in memory.
	syscall.Sync()
	os.Exit(1)
}
