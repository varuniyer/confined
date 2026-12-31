# The generator

The generator reads the source of a Go program and derives the system calls that it can make and the numeric arguments that it passes them, for the [settings](service-settings.md) `allowed_system_calls` and `allowed_arguments`.

## The system call filter of a Go program

These two commands derive the `allowed_system_calls` entry of a Go program, here the subreaper's:

```
(cd init && go-system-calls ./subreaper) > subreaper.list
allowed-system-calls arm64 subreaper.list
```

`allowed-system-calls` derives the entry from the list of `go-system-calls` and prints a JSON object whose one member is `allowed_system_calls`, a list of system call numbers. The `.list` file that `go-system-calls` printed holds each call under the name that the program's source gives it, or under the first in sorted order of the names that the standard library's `syscall` package and `golang.org/x/sys/unix` give a number with several names. The same two commands derive the entry of the connection limiter from `./connection-limiter` and the entry of the outbound proxy from `./outbound-proxy`.

### The functions that a program reaches

`go-system-calls` lists the calls of each function that the program reaches from `main`, from a package's initialization, and from the runtime's unexported functions, which assembly and the compiler call. A call of a named function reaches that function. A call of a function value reaches the functions that variable type analysis (VTA) finds for the value. A call of an interface's method reaches the method of every type that a reached function converts to an interface, and of every type that reflection derives from such a type, as Go's linker keeps them. The list takes every such method, because VTA loses an interface that passes through reflection or an `unsafe.Pointer`, as the contents of a `sync.Pool` and of an `atomic.Value` do.

Rules reach what VTA cannot follow:

- A lookup of a method through reflection, `Method` or `MethodByName`, reaches the methods that the linker keeps for it, of each type that an interface can hold: the methods of a constant name, and every exported method where the program computes the name or the index.
- A function type that reflection reads reaches every function of that type that a reached function holds as a value. Reflection reads the value that a reached function converts to an interface, the value's exported fields and elements, and the results of the methods and functions that reflection calls. Once the program reaches `reflect.NewAt`, which reads memory at an address of the program's choice, reflection reads every field.
- A conversion between a pointer and an `unsafe.Pointer` does the same for each function type that the pointer's memory holds, in place or behind a pointer, a slice, a map, or a channel, because the memory can be another type's under this one.
- `unsafe.Slice` and `unsafe.SliceData` do the same for the memory of their argument, and a `//go:linkname` that makes two variables one does it for the memory of both.
- A `//go:linkname` declaration without a body reaches the function that it stands for, whichever of the two files states the directive, and a call of the declaration passes that function its arguments.
- Any other function without a body is assembly. Its call reaches the functions that its `TEXT` block names and the functions that the call passes as arguments.

The runtime makes its own system calls from assembly, which defines each number. The list holds such a call unless every block that loads its number belongs to a function that nothing reaches, as the `socket` and `connect` of Android's log writer do. The four calls of the CPU profiler's timers stay out of the list of a program that leaves `runtime.SetCPUProfileRate` unreached, because that function alone starts the timers.

### One binary with several commands

A binary that holds a long-running server and a short command, such as one that hashes a password typed at a terminal, reaches the system calls of both from its `main` function. `-never-called` derives the list of the runs that skip every function it names. The names are functions of the main package, separated by commas:

```
go-system-calls -never-called hashCommand . > server.list
```

`go-system-calls` then skips every call that a named function makes, in its body or in a function literal inside it. Every function that a run executes lies on a chain of calls from `main` or from a package's initialization. In a run that skips the named functions, every such chain lies outside them, so the list holds each system call of that run that the list without the flag holds. The list therefore fits a filter that the init applies before it starts the program, for a service whose arguments keep the program out of the named functions. A run that does call one makes system calls outside the list, and the filter ends it.

### The arguments that a program starts with

Arguments after the main package are the arguments that the program starts with, those of its `command` in the configuration without the program's own path:

```
go-system-calls . -data-directory > server.list
```

Where a branch compares one of these arguments, `os.Args[i]`, with a string constant, `go-system-calls` follows the branch that the argument takes, so a command such as `hash` stays out of the list of a service whose arguments start another command. It follows every branch on an argument past the listed ones, such as one that an `arguments_file` adds, and every branch of a program that writes `os.Args`.

## The arguments of a Go program's calls

`go-system-calls` also follows each argument that `allowed_arguments` limits back to constants: through parameters to every caller, through function values, local variables, and bitwise ors, and in the runtime's functions, which assembly calls. It prints each combination of values on an `argument` line, and on an `unrestricted` line each argument that it cannot follow on some path, with the value that stopped it. An argument of a function that reflection, assembly, or an unfollowed function value can call is unrestricted, because the analysis lacks the values of those calls. Each argument of a limited call in the list has a line of one of the two types (see [A configuration with generated settings](#a-configuration-with-generated-settings) for what `generate-configuration` does with an `unrestricted` line).

The runtime's `getrandom` passes `mmap` the protection and the flags that the kernel's vDSO states as the program runs. Those two arguments therefore stay unrestricted in every program, and `generate-configuration` accepts their lines. The `clone` flags of a program that can execute another program are unrestricted too.

## A configuration with generated settings

`generate-configuration` reads a configuration in TOML and prints it as the JSON that the init reads, with the derived settings of each service and each `run_command` step in place:

```
generate-configuration confined.toml > confined.json
```

My [TOML-to-JSON](https://github.com/varuniyer/TOML-to-JSON) converts the file, and its [language page](https://github.com/varuniyer/TOML-to-JSON/blob/main/docs/language.md) states the subset of TOML that it takes. A program can write the configuration as JSON instead, in a file whose name ends otherwise than in `.toml`.

In the file it reads, a service or a `run_command` step holds a `generate` table where a derived setting would stand:

```toml
generate = {main_package_directory = "sources/server", settings = ["allowed_system_calls", "allowed_arguments"], never_called = ["hashCommand"]}
```

`settings` names what to derive: `allowed_system_calls`, from `go-system-calls` under the service's `command` or the step's `run_command` and `allowed-system-calls`, and `allowed_arguments`, from the same list. `main_package_directory` is relative to the configuration's directory. `never_called` beside it lists the functions that `go-system-calls` takes as `-never-called`, and the table can leave it out. A table with a `system_call_list_file` in the directory's place takes a list that `go-system-calls` printed where the program was compiled, under that build's Go release and tags.

The command fails on a setting that it cannot derive, on a system call whose number the program computes, and on a setting that the service or step also states, apart from `allowed_arguments`. It also fails on an unrestricted argument of a call whose rules the service or step leaves out. Stated rules take the place of any that the command derived for the call. The command writes the `flags` and `prot` of `mmap` and `mprotect` as one mask, and the `flags` of `clone` as a list of the derived values, each of which the init compares whole.

The file states each capability itself, such as `CAP_SYS_TIME` of a program that sets the clock. A service whose program executes another program also needs that program's system calls and arguments, because the child inherits the filter, and the command reads the service's own program alone. It runs `go-system-calls` and `allowed-system-calls` from its own directory, so build all three into one, with a checkout of TOML-to-JSON beside this repository:

```
(cd generator && CGO_ENABLED=0 go build -o ../build/ ./go-system-calls ./allowed-system-calls ./generate-configuration)
```

The init refuses a configuration with a `generate` table, so it takes the printed one.

A process takes its SELinux domain from the label of the file it runs. The command therefore warns where two services run one file and are confined differently, and each of them then needs a file of its own.

`match-kernel-cves` checks the printed configuration against the kernel's published CVEs (see [Kernel CVEs](kernel-cves.md)).

## Tested filters

Under filters that these commands derived, programs of other projects ran in the init on EC2 (m9g.medium, Fedora 45, kernel 7.3.9, arm64, 2026-12-21). wireguard-go 0.0.20250522, with 111 system calls, completed a handshake with a kernel WireGuard interface and carried traffic. hacdias's webdav v6.0.0, with 95, served PUT, GET, and PROPFIND.
