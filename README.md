# confined

confined is an init program that confines the services it starts, and a generator that derives each service's confinement. The d stands for daemon.

## Documentation

- [How the init starts](docs/init-start.md) covers the umask, the configuration's path, the environment, the `reexec` step, and the steps' output.
- [A service's user and group](docs/service-user-and-group.md) covers a service's ids, the helpers' ids and filters, and the TCP port lists.
- [An init that drops its privileges](docs/privilege-drop.md) covers the `drop_privileges` table and the reaper.
- [The generator](docs/generator.md) covers what the generator derives and its reference cases.
- [Builds and releases](docs/builds-and-releases.md) covers the CI runs, the releases, the committed system call lists, and the daily run.
- [Repository layout](docs/layout.md) names what each directory holds.
