# The configuration's steps

`/etc/confined.json` holds one JSON object, which `generate-configuration` makes from a TOML file (see [A configuration with generated settings](generator.md#a-configuration-with-generated-settings)). It has five members, each of which the configuration may leave out: `steps`, a list of steps, `services`, a list of services (see [A service's settings](service-settings.md)), `drop_privileges`, a table (see [An init that drops its privileges](privilege-drop.md)), `packet_filter`, a table (see [The packet filter](packet-filter.md)), and `network_namespaces`, a list of network namespaces (see [The network namespaces of the configuration](service-settings.md#the-network-namespaces-of-the-configuration)). The init reads the file with the standard library's decoder and accepts only the keys that these pages name, in every table.

The init performs the steps in order, then starts and watches the services. When the init refuses the configuration or a step fails, it logs the failure and restarts the machine.

Each step is a table that sets exactly one action, and the init refuses a configuration with a step that sets several actions or none:

- `mount` mounts a filesystem. Its table holds `source`, `target`, `filesystem`, `mount_flags`, and `mount_options`. The init makes the target directory first. `mount_flags` lists any of `ro`, `nosuid`, `nodev`, `noexec`, `bind`, `remount`, and `relatime`, and the init refuses a configuration with another flag.
- `partition` mounts the partition whose partition table name its `partition_table_name` holds. Its table also holds `target`, `filesystem`, `mount_flags`, and `mount_options`, as a `mount` table does. The init finds the partition in the kernel's own list of block devices, and the step fails when the partition has yet to appear at the end of the step's time limit.
- `run_command` holds a command and its arguments as a list. The init waits for the command's end, and the step fails when the command ends with a status other than 0 or runs past the step's time limit (see [How the init starts](init-start.md) for the command's environment and its output). The table also takes `capabilities`, which lists the capabilities that the command holds (see [A service's user and group](service-user-and-group.md)), and without it the command holds none. It takes `devices` and `disabled_defaults` too (see [The defaults](defaults.md)), and the lists of [a step's confinement](#a-steps-confinement). A step of another action refuses all of them.
- `execute_again`, set to `true`, executes the init again, and the next step starts in the new image (see [How the init starts](init-start.md)). A new SELinux policy gives PID 1 its own domain only at an exec.
- `switch_root` makes the directory that its `target` names the root. The init moves `/proc`, `/sys`, `/dev`, and `/run` into that directory and executes the file that its `new_init` names, with that path as the one argument and `PATH=/usr/sbin:/usr/bin` as the environment. The new init refuses [writable and executable memory](init-start.md#writable-and-executable-memory).

`timeout_seconds` beside an action holds the step's time limit in seconds, 1 or more, which are 90 without it.

## A step's confinement

A `run_command` step takes the lists of [a service's confinement](service-settings.md#the-confinement), with the same meaning for an absent list and for `"any"`. Without `allowed_system_calls`, the step keeps [the default filter](defaults.md#the-system-call-filter), because one program serves several steps, whose calls differ. The init leaves the destinations of each step unlimited, so a step whose `allowed_sockets` permits an internet socket states `destinations = "any"`, and the init refuses a list. A command reaches `/proc` and `/sys` only where a list names them. For the files that a dynamically linked command and an `ioctl` on a device take, see [the lists](service-settings.md#the-confinement) and [private devices](defaults.md#private-devices).

A path list gives the step a root and a mount namespace of its own, so a mount that it makes ends with it. Landlock also refuses `mount`, `umount`, and `pivot_root` to a process whose domain holds a filesystem rule, `connect_unix_paths` included. A step that mounts therefore states `"any"` for `read_paths`, `write_paths`, `execute_paths`, and `connect_unix_paths`, and lists `CAP_SYS_ADMIN`:

```toml
[[steps]]
run_command = ["/usr/sbin/unlock"]
capabilities = ["CAP_SYS_ADMIN"]
read_paths = "any"
write_paths = "any"
execute_paths = "any"
connect_unix_paths = "any"
```

The init refuses `"any"` for some of the four alone. A step ahead of a `switch_root` step in an initial `rootfs` states all four too, because the kernel refuses the `pivot_root` of a root of its own there.

A step with a list and without `CAP_SYS_ADMIN` runs with no-new-privileges, so an exec of it enters another SELinux domain only where the policy permits that under no-new-privileges. A step stays outside the signal and abstract socket scopes of a service's Landlock domain: it signals the daemon that an earlier step started and connects to the daemon's abstract sockets, where `allowed_sockets` permits `unix`. A step with a list is in a domain all the same, so it traces, and reads the `/proc` files that take tracing, only of the processes of its own domain. The init answers each `listen` of a step under [`bind_tcp_ports`](service-settings.md#the-confinement) until an `execute_again` step ends the init's image.
