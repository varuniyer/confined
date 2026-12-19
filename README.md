# confined

confined is an init program that confines the services it starts, and a generator that derives each service's confinement. The d stands for daemon.

- `init/` holds the init, which runs as PID 1. It performs the steps of `/etc/confined.json` in order, then starts and watches the services. It imports only Go's standard library, and `init/go.mod` lists no requirement. `init/dhcp-client/` holds the DHCP client it starts for the network.
- `generator/` holds the generator, which derives the most constrained settings and SELinux policy under which a given program still does its work. It is a Go module of its own, because it reads programs through `golang.org/x/tools`.

For each program the generator reads the source, finds every operation the program can perform on the kernel, and writes the program's confinement: the settings the init applies when it starts the service, and an SELinux module (`.te` and `.fc`). A small configuration for each program supplies the facts its source does not hold: the path of its binary, its directories and what each is for, its ports, and any feature the binary contains that the program should be denied.

The first analyzer covers Go programs.

## Reference cases

`generator/reference/` holds, for each program, a confinement written by hand and tested on a running system. The generator's output for that program is compared with it.

- `generator/reference/wireguard-go/` holds the module and sandbox settings under which wireguard-go 0.0.20250522 created its interface, took a key, port, and peer from `wg`, completed a handshake, carried traffic, took an MTU change and a port change, and removed its socket on stop, with zero denials logged (Fedora 45, selinux-policy 45.33, enforcing, hidden denials shown, 2026-12-18).
