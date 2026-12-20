# The generator

For each program the generator reads the source, finds every operation the program can perform on the kernel, and writes the program's confinement: the settings the init applies when it starts the service, and an SELinux module (`.te` and `.fc`). A small configuration for each program supplies the facts its source lacks: the path of its binary, its directories and what each is for, its ports, and any feature the binary contains that the program should be denied.

The first analyzer covers Go programs.

## Reference cases

`generator/reference/` holds, for each program, a confinement written by hand and tested on a running system. The generator's output for that program is compared with it.

- `generator/reference/wireguard-go/` holds the module and sandbox settings under which wireguard-go 0.0.20250522 created its interface, took a key, port, and peer from `wg`, completed a handshake, carried traffic, took an MTU change and a port change, and removed its socket on stop, with zero denials logged (Fedora 45, selinux-policy 45.33, enforcing, hidden denials shown, 2026-12-18).
