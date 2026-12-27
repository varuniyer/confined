# The generator

The generator reads the source of a Go program and derives the system calls that it can make and the numeric arguments that it passes them, for the [settings](service-settings.md) `allowed_system_calls` and `allowed_arguments`.

## The system call filter of a Go program

These two commands derive the `allowed_system_calls` entry of a Go program, here the subreaper's:

```
(cd init && go-system-calls ./subreaper) > subreaper.list
allowed-system-calls arm64 subreaper.list
```

`allowed-system-calls` derives the entry from the list of `go-system-calls` and prints a JSON object whose one member is `allowed_system_calls`, a list of system call numbers. The `.list` file that `go-system-calls` printed holds each call under the name that the program's source gives it, or under the first in sorted order of the names that the standard library's `syscall` package and `golang.org/x/sys/unix` give a number with several names. The same two commands derive the entry of the connection limiter from `./connection-limiter` and the entry of the outbound proxy from `./outbound-proxy`.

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

`go-system-calls` also follows each argument that `allowed_arguments` limits back to constants: through parameters to every caller, through function values, local variables, and bitwise ors, and in the runtime's functions, which assembly calls. It prints each combination of values on an `argument` line, and on an `unrestricted` line each argument that it cannot follow on some path, with the value that stopped it. `generate-configuration` then leaves that argument unrestricted, so the service keeps every value that the analysis lacks. Of `level` and `optname`, an unrestricted `level` leaves the whole call unrestricted, and an unrestricted `optname` leaves unrestricted the names of the levels that it comes with.

The `mmap` arguments of every program that uses the runtime's `getrandom` stay unrestricted, because the kernel states them as the program runs, as do the `clone` flags of a program that can execute another program.

## A configuration with generated settings

`generate-configuration` prints a configuration with each service's derived settings in place:

```
generate-configuration confined.json > generated.json
```

In the file it reads, a service holds a `generate` table where a derived setting would stand:

```
"generate": {"main_package_directory": "sources/server", "settings": ["allowed_system_calls", "allowed_arguments"]}
```

`settings` names what to derive: `allowed_system_calls`, from `go-system-calls` under the service's `command` and `allowed-system-calls`, and `allowed_arguments`, from the same list. `main_package_directory` is relative to the configuration's directory. A table with a `system_call_list_file` in its place takes a list that `go-system-calls` printed where the program was compiled, under that build's Go release and tags. The command fails on a setting that it cannot derive, on a system call whose number the program computes, and on a setting that the service also states, apart from `allowed_arguments`. A service can state the rules of a call whose arguments the command leaves unrestricted, and those rules take the place of any that it derived for the call. The command warns of each unrestricted argument.

The file states each capability itself, such as `CAP_SYS_TIME` of a program that sets the clock. A service whose program executes another program also needs that program's system calls and arguments, because the child inherits the filter, and the command reads the service's own program alone. It runs `go-system-calls` and `allowed-system-calls` from its own directory, so build all three into one:

```
(cd generator && CGO_ENABLED=0 go build -o ../build/ ./go-system-calls ./allowed-system-calls ./generate-configuration)
```

The init refuses a configuration with a `generate` table, so it takes the printed one.

A process takes its SELinux domain from the label of the file it runs. The command therefore warns where two services run one file and are confined differently, and each of them then needs a file of its own.

`match-kernel-cves` checks the printed configuration against the kernel's published CVEs (see [Kernel CVEs](kernel-cves.md)).

## Tested filters

Under filters that these commands derived, programs of other projects ran in the init on EC2 (m9g.medium, Fedora 45, kernel 7.3.9, arm64, 2026-12-21). wireguard-go 0.0.20250522, with 111 system calls, completed a handshake with a kernel WireGuard interface and carried traffic. hacdias's webdav v6.0.0, with 95, served PUT, GET, and PROPFIND.
