# An init that drops its privileges

With a `drop_privileges` table in its configuration, PID 1 holds privileges only while it sets the machine up. It performs the steps and starts every service once, each with its sockets, network namespace, cgroup, helpers, and confinement (see [A service's settings](service-settings.md)). It then takes the `user_number` and `group_number` that the table names, as a service takes its own (see [A service's user and group](service-user-and-group.md)). It sets no-new-privileges and applies to itself the confinement that the table holds. It executes the subreaper in its place, so the memory that held the configuration is gone. From then on PID 1 waits for every child and copies the services' output to the console.

Once PID 1 holds no capability, the kernel restarts the machine when the subreaper ends. When a service with `restart`, a connection limiter, or an outbound proxy ends, the subreaper ends, the kernel panics because PID 1 ended, and `panic=10` on the kernel command line restarts the machine ten seconds later. A start that fails restarts the machine too, and the init refuses a service with `every_seconds`. Work that needs a privilege after the start runs as a service of its own, which holds that privilege from its start.

Give the table's `user_number` to the subreaper alone, because a process that runs as the same user can trace the subreaper and send it signals. The init refuses a service or a helper that names that `user_number`.

The exec of the subreaper also bears on [other processes' scheduling](defaults.md#other-processes-scheduling) and on [`bind_tcp_ports`](service-settings.md#the-confinement).

The generator derives the subreaper's `allowed_system_calls` entry (see [The system call filter of a Go program](generator.md#the-system-call-filter-of-a-go-program)), and the repository holds it for each architecture (see [The system call lists of the init's commands](builds.md#the-system-call-lists-of-the-inits-commands)). The table takes that member beside its user and group numbers:

```
"drop_privileges": {
  "user_number": 990,
  "group_number": 990,
  "allowed_system_calls": [17, 19, 20]
}
```

The subreaper runs under a Landlock filesystem ruleset whose one rule admits the subreaper's own file, so each file it opens after its start fails with "permission denied". It also runs under empty lists of TCP and UDP ports, `allowed_sockets`, `allowed_ioctls`, and `connect_unix_paths`, so each `socket` and `ioctl` that it makes fails with "Operation not permitted", and so does each `socketpair` other than a pair of Unix stream or sequenced-packet sockets. For the Landlock versions that the Unix paths and the UDP ports take, see [The confinement](service-settings.md#the-confinement). The init therefore refuses a table that holds any of these lists. The subreaper writes to the descriptors that it started with.

In a rootless Podman container whose PID 1 was the init, `/proc/1/status` read the table's user and group numbers on the `Uid` and `Gid` lines and an empty `Groups` line once the subreaper ran. It read zero for `CapInh`, `CapPrm`, `CapEff`, `CapBnd`, and `CapAmb`, `NoNewPrivs` 1, and `Seccomp` 2, under the 79 system calls that the generator listed for arm64. The subreaper logged the services' lines, left no zombie of children that ran as user 0 and as another user, and ended with status 1 when a service with `restart` ended and when a connection limiter was killed (kernel 7.3.9, 2026-12-19).
