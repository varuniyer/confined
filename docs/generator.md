# The generator

The generator derives the most constrained settings and SELinux policy under which a given program still does its work. For each program the generator reads the source, finds every operation the program can perform on the kernel, and writes the program's confinement: the settings the init applies when it starts the service, and an SELinux module (`.te` and `.fc`). A small configuration for each program supplies the facts its source lacks: the path of its binary, its directories and what each is for, its ports, and any feature the binary contains that the program should be denied.

The first analyzer covers Go programs.

## The system call filter of a Go program

These two commands derive the `allowed_syscalls` entry of a Go program, here the reaper's:

```
(cd init && go-operations ./reaper) > reaper.list
allowed-syscalls arm64 reaper.list
```

`allowed-syscalls` derives the entry from the list of `go-operations` and prints a JSON object whose one member is `allowed_syscalls`, a list of system call numbers. The `.list` file that `go-operations` printed holds each call under the name that the program's source gives it, or under the first in sorted order of the names that the standard library's `syscall` package and `golang.org/x/sys/unix` give a number with several names. The same two commands derive the entry of the connection limiter from `./connection-limiter` and the entry of the outbound proxy from `./outbound-proxy`.

## Reference cases

`generator/reference/` holds, for each program, a confinement written by hand and tested on a running system. The generator's output for that program is compared with it.

- `generator/reference/wireguard-go/` holds the module and sandbox settings under which wireguard-go 0.0.20250522 created its interface, took a key, port, and peer from `wg`, completed a handshake, carried traffic, took an MTU change and a port change, and removed its socket on stop, with zero denials logged (Fedora 45, selinux-policy 45.33, enforcing, hidden denials shown, 2026-12-18).
