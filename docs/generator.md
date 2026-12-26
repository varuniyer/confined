# The generator

The generator derives the most constrained settings and SELinux policy under which a given program still does its work. For each program the generator reads the source, finds every operation the program can perform on the kernel, and writes the program's confinement: the settings the init applies when it starts the service, and an SELinux module (`.te` and `.fc`). A small configuration for each program supplies the facts its source lacks: the path of its binary, its directories and what each is for, its ports, and any feature the binary contains that the program should be denied.

The first analyzer covers Go programs.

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

## A configuration with generated settings

`generate-configuration` prints a configuration with each service's derived settings in place:

```
generate-configuration confined.json > generated.json
```

In the file it reads, a service holds a `generate` table where a derived setting would stand:

```
"generate": {"main_package_directory": "sources/server", "settings": ["allowed_system_calls"]}
```

`settings` names what to derive: `allowed_system_calls`, from `go-system-calls` under the service's `command` and `allowed-system-calls`, and `capabilities`, from `go-accesses`, which derives `CAP_SYS_TIME` alone. `main_package_directory` is relative to the configuration's directory. A table with a `system_call_list_file` in its place takes a list that `go-system-calls` printed where the program was compiled, under that build's Go release and tags. The command fails on a setting that it cannot derive, on a setting that the service also states, and on a system call whose number the program computes. A service whose program executes another program also needs that program's system calls, because the child inherits the filter, and the command reads the service's own program alone. It runs `go-system-calls`, `allowed-system-calls`, and `go-accesses` from its own directory, so build all four into one:

```
(cd generator && CGO_ENABLED=0 go build -o ../build/ ./go-system-calls ./allowed-system-calls ./go-accesses ./generate-configuration)
```

The init refuses a configuration with a `generate` table, so it takes the printed one.

A process takes its SELinux domain from the label of the file it runs. The command therefore warns where two services run one file and are confined differently, and each of them then needs a file of its own.

## The accesses of a Go program

`go-accesses` derives what a program uses beyond its runtime: the files it opens, its ioctl requests, and the capabilities of its system calls.

```
(cd phc-clock-sync && go-accesses .)
```

It prints SELinux rules in CIL and, in a comment, the program's `confined.json` settings. The CIL holds the program's rules alone, without a base policy, and the settings leave out `command` and `allowed_system_calls`. SELinux checks the label of the file that a symbolic link points to, so a rule for a link's path takes that file's label.

`go-accesses -explain .` prints in place of the rules each path, ioctl command, capability, and pipe that they allow, and under each one the functions whose calls require it, from `main` or `init` on. Where several chains of calls require one permission, it prints one of the shortest that it found.

The analysis follows each path and request back through parameters to constants. It follows a function value to the call that passed it, and it skips a branch whose condition is a constant. A value that the program computes as it runs makes it fail and print the chain of calls that reaches each.

The analysis reads the number of every system call that the program can make outside the runtime. It fails on a call whose number is absent from its classifications, such as a socket or a rename, on a bodiless function of `golang.org/x/sys/unix`, and on a raw system call function that the program holds as a value.

## Hand-written confinements

`generator/hand-written-confinements/` holds, for each program, a confinement written by hand and tested on a running system. The generator's output for that program is compared with it.

- `generator/hand-written-confinements/wireguard-go/` holds the module and service restrictions under which wireguard-go 0.0.20250522 created its interface, took a key, port, and peer from `wg`, completed a handshake, carried traffic, took an MTU change and a port change, and removed its socket on stop, with zero denials logged (Fedora 45, selinux-policy 45.33, enforcing, hidden denials shown, 2026-12-18).
- `generator/hand-written-confinements/wireguard-go/arm64.list` and `arm64.json` hold what `go-system-calls` and `allowed-system-calls` print for wireguard-go 0.0.20250522, 111 system calls. wireguard-go ran as user 0 under that filter in the init on EC2, where a kernel WireGuard interface in a network namespace completed a handshake with it, answered 3 of 3 pings, carried a 20 MB download, and kept running for 60 seconds on its first start (m9g.medium, Fedora 45, kernel 7.3.9, enforcing, two boots, 2026-12-21).
- `generator/hand-written-confinements/webdav/arm64.list` and `arm64.json` hold the same for hacdias's webdav v6.0.0, 95 system calls. The server ran as a user of its own under that filter and answered a PUT with 201, a GET with the file, a PROPFIND with 207, and a wrong password with 401, in four boots in the init on the same EC2 machine (2026-12-21).

Both lists cover arm64, the one architecture they ran on. The commands that write them take the program's source at the named release:

```
(cd wireguard-go && GOARCH=arm64 go-system-calls .) > generator/hand-written-confinements/wireguard-go/arm64.list
allowed-system-calls arm64 generator/hand-written-confinements/wireguard-go/arm64.list > generator/hand-written-confinements/wireguard-go/arm64.json
```
