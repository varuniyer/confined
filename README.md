# confined

confined is an init program that confines the services it starts, and a generator that derives each service's confinement. The d stands for daemon.

- `init/` holds the init, which runs as PID 1. It performs the steps of `/etc/confined.json` in order, then starts and watches the services. That file is JSON written by hand, which the init reads with the standard library's decoder. It imports only Go's standard library, and `init/go.mod` lists no requirement. Each run of `.github/workflows/ci.yml` lists the packages that the module's commands compile in on each architecture and fails when one comes from another module. `init/dhcp-client/` holds the DHCP client it starts for the network. `init/reaper/` holds the command that takes its place under `drop_privileges`.
- `generator/` holds the generator, which derives the most constrained settings and SELinux policy under which a given program still does its work. It is a Go module of its own, because it reads programs through `golang.org/x/tools`.

## Documentation

- [How the init starts](docs/init-start.md) covers the umask, the configuration's path, the environment, the `reexec` step, and the steps' output.
- [A service's user and group](docs/service-user-and-group.md) covers a service's ids, the helpers' ids and filters, and the TCP port lists.
- [An init that drops its privileges](docs/privilege-drop.md) covers the `drop_privileges` table and the reaper.
- [The generator](docs/generator.md) covers what the generator derives and its reference cases.
- [Builds and releases](docs/builds-and-releases.md) covers the CI runs, the releases, the committed system call lists, and the daily run.
