# The configuration's steps

`/etc/confined.json` holds one JSON object with four members, each of which the configuration may leave out: `steps`, a list of steps, `services`, a list of services (see [A service's settings](service-settings.md)), `drop_privileges`, a table (see [An init that drops its privileges](privilege-drop.md)), and `packet_filter`, a table (see [The packet filter](packet-filter.md)). That file is JSON written by hand, which the init reads with the standard library's decoder. The init accepts only the keys that these pages name, in every table.

The init performs the steps in order, then starts and watches the services. When the init refuses the configuration or a step fails, it logs the failure and restarts the machine.

Each step is a table that sets exactly one action, and the init refuses a configuration with a step that sets several actions or none:

- `mount` mounts a filesystem. Its table holds `source`, `target`, `filesystem`, `mount_flags`, and `mount_options`. The init makes the target directory first. `mount_flags` lists any of `ro`, `nosuid`, `nodev`, `noexec`, `bind`, `remount`, and `relatime`, and the init refuses a configuration with another flag.
- `partition` mounts the partition whose partition table name its `partition_table_name` holds. Its table also holds `target`, `filesystem`, `mount_flags`, and `mount_options`, as a `mount` table does. The init finds the partition in the kernel's own list of block devices, and the step fails when the partition has yet to appear at the end of the step's time limit.
- `run_command` holds a command and its arguments as a list. The init waits for the command's end, and the step fails when the command ends with a status other than 0 or runs past the step's time limit (see [How the init starts](init-start.md) for the command's environment and its output). The table also takes `capabilities`, which lists the capabilities that the command holds (see [A service's user and group](service-user-and-group.md)), and without it the command holds none. It takes `devices` and `disabled_defaults` too (see [The defaults](defaults.md)). A step of another action refuses all three.
- `execute_again`, set to `true`, executes the init again, and the next step starts in the new image (see [How the init starts](init-start.md)). A new SELinux policy gives PID 1 its own domain only at an exec.
- `switch_root` makes the directory that its `target` names the root. The init moves `/proc`, `/sys`, `/dev`, and `/run` into that directory and executes the file that its `new_init` names, with that path as the one argument and `PATH=/usr/sbin:/usr/bin` as the environment. The new init refuses [writable and executable memory](init-start.md#writable-and-executable-memory).

`timeout_seconds` beside an action holds the step's time limit in seconds, 1 or more, which are 90 without it.
