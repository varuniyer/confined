# The run mode

`init run <configuration> <cgroup>` runs each service of a configuration once, in order, on a running machine, such as for the steps of a build. It exits with status 0 when every service ended with status 0, and with status 1 at the first that failed. The caller is user 0, is the one process of a cgroup below `/sys/fs/cgroup` that holds the `memory`, `pids`, and `cpu` controllers, and is a process other than PID 1.

The configuration holds `services` alone, without `steps`, `drop_privileges`, and `packet_filter`, and each service has `wait` and neither `restart` nor `every_seconds`. The init leaves every kernel setting as the machine set it. It logs a service's [output](service-settings.md) without the limit on its lines. After each service, it ends every process of the service's and helpers' cgroups and removes them. A `SIGTERM`, `SIGINT`, or `SIGHUP` does the same and ends the run with status 1.
