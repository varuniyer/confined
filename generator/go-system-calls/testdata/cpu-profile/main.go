// The program sets a CPU profiling rate, after which the runtime sets the profiler's timers.
package main

import "runtime"

func main() {
	runtime.SetCPUProfileRate(100)
}
