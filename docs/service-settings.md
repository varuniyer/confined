# A service's settings

Each table of the configuration's `services` list holds the settings of one service (see [The configuration's steps](steps.md)). The init starts the services in the list's order, each once the service before it has started.

## The command and its runs

- `name` names the service in the log and its cgroup, `/sys/fs/cgroup/<name>`. It holds letters, digits, and, after its first character, `.`, `_`, and `-`, and each service has a name of its own, which also differs from the cgroup name of every helper: `<name>-limiter-<index>` for each `limited_listen` table of a service and `<name>-proxy` for its outbound proxy.
- `command` holds the program and its arguments as a list of one entry or more. The init looks a program name without a slash up in `/usr/sbin` and `/usr/bin`.
- `environment` lists the `NAME=value` entries that the service starts with (see [How the init starts](init-start.md)).
- `wait`, set to `true`, makes the init wait for the service's end before it starts the next service. A first run that ends with a status other than 0 then counts as a start that failed.
- `restart`, set to `true`, makes the init start the service again after each end and after each start that failed, whatever part of the start failed. The pause before a restart is five seconds at first and doubles with each restart up to five minutes, and a run of five minutes or more starts it over. The init logs each pause longer than five seconds.
- `every_seconds`, 1 or more, makes the init start the service again that many seconds after each end, whatever `restart` holds. After a start that failed, the init waits the pause of a `restart` service where that pause is the longer one.
- `memory_max` holds the text that the init writes to `memory.max` of the service's cgroup before each start: `max`, or a number of bytes with at most one suffix of `K`, `M`, `G`, `T`, `P`, and `E`, such as `512M`. See [The cgroups](#the-cgroups) for the cgroup's `memory.swap.max`.
- `user_id` and `group_id` name the user and the group that the service runs as (see [A service's user and group](service-user-and-group.md)).
- `owned_directories` lists the directories that the init makes before the start and gives to the service's user and group with mode 0700. It needs a `user_id` and a `group_id`. Each entry is an absolute path without `.`, `..`, and a doubled or last slash, and it lies outside every owned directory of another service. The init opens each component of the path as a directory beneath the one before it, so a start fails where a component is a symbolic link.

When the start of a service with `wait` fails, the init restarts the machine. After a failed first start of another service, the init logs the service's name and the error and goes on to the next service. A start that failed closes the sockets and the private network that it made. It ends the helpers that it started and removes their cgroups and the Unix sockets under `/run/confined`. The init logs each later start that failed with its error (see [An init that drops its privileges](privilege-drop.md) for an init with a `drop_privileges` table).

## The cgroups

Before the first service, PID 1 moves itself and each process that a step left running into the cgroup `/sys/fs/cgroup/init`, whose name is reserved for it, and writes `+memory +pids +cpu` to `/sys/fs/cgroup/cgroup.subtree_control`, so each cgroup below holds the files of those three controllers, and the kernel divides processor time among the cgroups by their equal `cpu.weight`. The move leaves the cgroup above without a process, which a container's own cgroup needs for that write. The init restarts the machine when the write fails.

The init makes the cgroup of a service or a helper and writes the cgroup's limits before the process starts. PID 1 makes each child in the init's cgroup, and the launch image moves itself into the cgroup of the service or the helper as its first act, before it takes ids, applies the confinement, and executes the command. Go's runtime keeps the thread that makes a child, and with it one of its processors, until the child's exec. The init's cgroup stands outside the limits and a freeze of a service's cgroup, so the child reaches that exec at once.

Each service and each helper also starts in an IPC namespace of its own, so its System V objects and POSIX message queues are out of every other process's reach and end with its last process. A service's `pids.max` is 4096. Beside each `memory.max` that it writes, the init writes 0 to `memory.swap.max`, so the kernel moves none of the cgroup's memory to swap, a zram device and zswap included, and ends a process of a cgroup whose memory reaches the limit. It logs once and passes over `memory.swap.max` where a cgroup lacks the file, as in a kernel without `CONFIG_SWAP`. A connection limiter and an outbound proxy each get a `memory.max` of 256M and a `pids.max` of 256: with 1024 open connections that all carried data, a limiter held 49 MB and 6 threads on 4 processors (kernel 7.3.9, 2026-12-19).

## The output

The init and the reaper log each line that a service or a helper writes to its standard output or standard error, under the service's or helper's name. A line longer than 256 bytes continues as the next line. Each control character other than a tab and each byte outside UTF-8 becomes a question mark, so a terminal shows each logged line as one line that starts with `confined:` and the writer's name. Each name logs 40 lines at once, counted over every start of that name. After them it logs one more line each 10 seconds and drops the others. A line with the number of dropped lines precedes the next line that it logs, and it follows the first dropped line by 10 seconds, or the end of the output, where that comes sooner. A name's 40 lines take at most 12 KiB of a console that keeps 64 KiB, and a name that keeps writing afterwards takes over 30 minutes to fill 64 KiB. The init logs every line of a step in the same form, because a step is part of the configuration.

## The sockets

`listen` lists sockets that the init binds and passes to the service as file descriptors from 3 on, in the list's order. Each entry is `tcp:<port>`, a listening TCP socket on that port, or `udp:<port>`, a UDP socket on that port, with a port from 1 to 65535.

`limited_listen` lists tables, each of which puts a connection limiter in front of the service. The limiter holds the listening TCP socket and joins each connection that it admits to the service. The service receives a listening Unix socket, `/run/confined/<name>-<index>.sock`, as the next file descriptor after those of `listen`. Each table holds:

- `address` holds the IPv4 address and port of the TCP socket, such as `192.0.2.1:443`, with a port from 1 to 65535.
- `sources` lists one or more prefixes, each an address, a slash, and a prefix length, such as `192.0.2.0/24`, and the limiter closes a connection from an address outside them.
- `connections_per_minute` and `open_connections`, each 1 or more, limit the connections that the limiter admits from one address within a minute and at one time.
- `block_seconds`, 0 or more, sets how long the limiter closes every connection from an address after a connection of that address passed a limit.
- `proxy_protocol`, set to `true`, makes the limiter send a line of version 1 of the PROXY protocol, with the client's address and port, ahead of each connection's data.
- `service_address` holds an IPv4 address and port, in the form of `address`, that the service binds itself inside its private network. The limiter then joins that network and connects to the address in place of a Unix socket. A table with a `service_address` belongs to a service with a `private_network` table.
- The limiter takes the table's `user_id`, `group_id`, and settings of [the confinement](#the-confinement).

The init refuses a configuration in which a `listen` entry or a setting of a `limited_listen` table has another form or value.

An init that keeps its privileges starts a connection limiter or an outbound proxy again after it ends, with the pause of a `restart` service.

A connection limiter and an outbound proxy each hold at most 1024 connections open and close a connection that arrives beyond them, with one log line a minute. Each closes a joined pair of connections after 30 minutes without a byte in either direction. After an error of `accept` that passes, such as a process at its limit of file descriptors, each logs the error, waits a second, and accepts again.

## The private network

A service with a `private_network` table runs in a network namespace of its own, which holds a loopback interface alone. With a `proxy_port` from 1 to 65535 in the table, an outbound proxy outside the namespace listens on that port of the namespace's address 127.0.0.1. It is an HTTP CONNECT proxy. It connects only to the entries of the table's `destinations` list, each a host, a colon, and a port from 1 to 65535, such as `example.org:443`, and only at a public IPv4 address, whatever a destination's name resolves to. A proxy without destinations answers every request with 403, and so does every proxy for a request that is longer than 4096 bytes, its header included, or that takes more than 10 seconds to arrive. The init refuses a configuration in which one of these two settings has another form or value, or in which a table holds `destinations` without a `proxy_port`. The proxy takes the table's `user_id`, `group_id`, and settings of [the confinement](#the-confinement).

## The confinement

A service, a `limited_listen` table, and a `private_network` table with a `proxy_port` each take these three settings, and the `drop_privileges` table takes the first (see [An init that drops its privileges](privilege-drop.md)):

- `allowed_syscalls` lists the numbers of the system calls that the process may make, on the machine's architecture, as a list of one number or more, each from 0 to 2147483647. Without the setting, the process runs without a system call filter. The init adds `execve`, `write`, and `exit_group`, so a process whose command failed to execute reports the error and ends. Another call fails with "Operation not permitted", and a call of another architecture ends the process. Five rules hold in every filter, for a call that the list names too. `clone` and `unshare` fail with "Operation not permitted" when their flags name a new namespace. `setns` fails the same way, and so does `ioctl` with `TIOCSTI` or `TIOCLINUX`, the two requests that put input into a terminal. `clone3` fails with "Function not implemented", which a C library takes as a kernel without the call, so it calls `clone`, whose flags the filter reads.
- `connect_tcp_ports` lists the ports, each from 0 to 65535, to which the process may open TCP connections, and an empty list permits none.
- `bind_tcp_ports` lists the ports, each from 0 to 65535, on which the process may bind a TCP socket, and an empty list permits none.

The init sets no-new-privileges on a service that names ids, one of these three settings, or a `private_network`, and on every helper. Every service and every helper starts in a Landlock domain of its own, which its children share. A process in a domain sends signals to the processes of its domain alone and connects to the abstract Unix sockets that a process of its domain bound, and the kernel answers each other attempt with "Operation not permitted". It also reads the `environ`, `fd`, and `ns` entries under `/proc` of its domain's processes alone and traces them alone, and the kernel answers each other attempt with "Permission denied". A service that runs as user 0 without one of those settings starts in such a domain too, where it keeps its capabilities and runs without no-new-privileges, so its exec still enters the SELinux domain that the policy names. Such a service ends another service through the `cgroup.kill` file of that service's cgroup.

The command of a `run` step and each process that it leaves running stay outside every domain: a step is part of the configuration, and a later step signals or connects to the daemon that an earlier step started. An init that keeps its privileges stands outside every domain too, so it signals each service and helper. The reaper runs in a domain of its own and sends no signal. PID 1 restarts the machine at its start where the kernel's Landlock is older than version 6, which Linux 6.12 added.

Each helper runs under a system call filter: a `limited_listen` table and a `private_network` table with a `proxy_port` each name the `allowed_syscalls` of their helper, and the init refuses a configuration that leaves one out. The generator derives each helper's entry (see [The system call filter of a Go program](generator.md#the-system-call-filter-of-a-go-program)), and the repository holds it for each architecture (see [The system call lists of the init's commands](builds-and-releases.md#the-system-call-lists-of-the-inits-commands)).

An empty `connect_tcp_ports` list keeps a limiter that forwards to a Unix socket from every TCP connection, and a proxy's list holds the ports of its destinations.

Landlock's port rules pass every MPTCP socket, so a port list holds only where `net.mptcp.enabled` reads 0. The init writes that value in each private network it makes and, among its kernel settings, for the network that it starts in (see [The kernel settings](init-start.md#the-kernel-settings)). The launch stops with an error where a process with a port list would run with MPTCP on, and where it cannot read the value while `/proc/sys/net` lacks its `ipv4` directory or holds an `mptcp` one.

`selinux_context` names the SELinux context of the service. The init compares what the kernel reports for each service and helper that it started with the configuration: no-new-privileges, the system call filter, the ids, the capability sets, the cgroup, the IPC namespace, the network namespace, and the SELinux context. It restarts the machine on a difference. The init also compares the file that the process runs with its own, by device and inode. Where the launch image still runs five seconds after its start, as in a cgroup that another process froze, the init kills it and the processes of the service's or helper's cgroup, removes the cgroup, and counts the start as one that failed.

In a rootless Podman container whose PID 1 was the init, a service inside a private network with `connect_tcp_ports` of 3128 and `bind_tcp_ports` of 8080 reached its proxy, bound port 8080, and got "permission denied" for a bind of port 8082 and a connection to port 8080 (kernel 7.3.9, 2026-12-19).
