# The run mode

`init run <configuration> <cgroup>` runs each service of a configuration once, in order, on a running machine, such as for the steps of a build. It exits with status 0 when every service ended with status 0, and with status 1 at the first that failed. The caller is user 0, is the one process of a cgroup below `/sys/fs/cgroup` that holds the `memory`, `pids`, and `cpu` controllers, and is a process other than PID 1.

The configuration holds `services` and `network_namespaces` alone, without `steps`, `drop_privileges`, and `packet_filter`, and each service has `wait` and neither `restart` nor `every_seconds`. The init leaves every kernel setting as the machine set it. It logs a service's [output](service-settings.md) without the limit on its lines. After each service, it ends every process of the service's and helpers' cgroups and removes them. A `SIGTERM`, `SIGINT`, or `SIGHUP` does the same and ends the run with status 1.

## An image's root

A service with an `image_root` table takes as its root a directory that holds the unpacked tree of a container image, in a PID namespace of its own, where its command is PID 1:

```
{"name": "build", "command": ["make"], "wait": true, "memory_max": "max", "allowed_system_calls": "any",
  "read_paths": ["/"], "write_paths": ["/"], "execute_paths": ["/"], "disabled_defaults": ["executable_mapping_block"],
  "image_root": {"directory": "/srv/build/rootfs", "working_directory": "/source",
    "binds": [{"source": "/etc/resolv.conf", "target": "/etc/resolv.conf"},
              {"source": "/srv/build/output", "target": "/output", "writable": true}]}}
```

- `directory` is the tree, which the service writes, and its changes stay there.
- `binds` lists files and trees of the machine, each with its `source`, its `target` in the root, and `writable`, without which it is read-only.
- `working_directory` is the directory in the root where the command starts, `/` without it.

The root has a new `/proc` with the protected paths, a private `/dev` with the service's `devices`, and an empty, read-only `/sys`. A bind of `/sys` shows the machine's. A service with the [machine's network](defaults.md#what-the-defaults-leave-shared) takes a bind of `/etc/resolv.conf` to resolve names.
