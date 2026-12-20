# An init that drops its privileges

With a `drop_privileges` table in its configuration, PID 1 holds privileges only while it sets the machine up. It performs the steps and starts every service once, each with its sockets, network namespace, cgroup, helpers, and confinement (see [A service's user and group](service-user-and-group.md)). It then empties its capability bounding set, clears its supplementary groups, and takes the `user_id` and `group_id` that the table names, each a number greater than 0. It empties its effective, permitted, inheritable, and ambient sets. It sets no-new-privileges and applies to itself the confinement that the table holds. It executes the reaper in its place, so the memory that held the configuration is gone. From then on PID 1 reaps children and copies the services' output to the console.

Once PID 1 holds no capability, the kernel restarts the machine when the reaper ends. When a service with `restart`, a connection limiter, or an outbound proxy ends, the reaper ends, the kernel panics because PID 1 ended, and `panic=10` on the kernel command line restarts the machine ten seconds later. A start that fails restarts the machine too, and the init refuses a service with `every_seconds`. Work that needs a privilege after the start runs as a service of its own, which holds that privilege from its start.

Give the table's `user_id` to the reaper alone, because a process that runs as the same user can trace the reaper and send it signals. The init refuses a service or a helper that names that `user_id`.

`generator/init-system-calls/reaper/` holds the reaper's `allowed_syscalls` entry for each architecture, which the generator derives as it derives a service's:

```
(cd init && go-operations ./reaper) > reaper.list
allowed-syscalls arm64 reaper.list
```

`allowed-syscalls` prints a JSON object whose one member is `allowed_syscalls`, a list of system call numbers, and the table takes that member beside its ids:

```
"drop_privileges": {
  "user_id": 990,
  "group_id": 990,
  "allowed_syscalls": [17, 19, 20]
}
```

The `.list` file that `go-operations` printed holds each call under the name that the program's source gives it. An empty `connect_tcp_ports` or `bind_tcp_ports` list in the table also keeps the reaper from TCP.

In a rootless Podman container whose PID 1 was the init, `/proc/1/status` read the table's ids on the `Uid` and `Gid` lines and an empty `Groups` line once the reaper ran. It read zero for `CapInh`, `CapPrm`, `CapEff`, `CapBnd`, and `CapAmb`, `NoNewPrivs` 1, and `Seccomp` 2, under the 79 system calls that the generator listed for arm64. The reaper logged the services' lines, left no zombie of children that ran as user 0 and as another user, and ended with status 1 when a service with `restart` ended and when a connection limiter was killed (kernel 7.3.9, 2026-12-19).
