# confined

confined is an init program that confines the services it starts, and a generator that derives each service's confinement. The d stands for daemon.

- `init/` holds the init, which runs as PID 1. It performs the steps of `/etc/confined.json` in order, then starts and watches the services. That file is JSON written by hand, which the init reads with the standard library's decoder. It imports only Go's standard library, and `init/go.mod` lists no requirement. Each run of `.github/workflows/ci.yml` lists the packages that the module's commands compile in on each architecture and fails when one comes from another module. `init/dhcp-client/` holds the DHCP client it starts for the network. `init/reaper/` holds the command that takes its place under `drop_privileges`.
- `generator/` holds the generator, which derives the most constrained settings and SELinux policy under which a given program still does its work. It is a Go module of its own, because it reads programs through `golang.org/x/tools`.

## How the init starts

The init sets its umask to 022 before anything else, so each step, helper, and service creates its files with no write bit for the group or for other users. A service that needs a stricter umask sets its own.

PID 1 reads `/etc/confined.json` whatever its arguments and its environment hold, because the kernel passes the words of its command line that it leaves unrecognized to the init. A test places its configuration at that path, with a bind mount or in a mount namespace of its own. A process other than PID 1 runs the init's binary only as the launch image of a service or a helper, and it ends with an error under other arguments.

The kernel also gives PID 1 an environment, which holds each `name=value` word of its command line that it leaves unrecognized. PID 1 executes itself once, as its first act, with an environment of `PATH=/usr/sbin:/usr/bin` alone. Every later image of the init starts with that environment, the image after a `reexec` step and the reaper included. A step and a helper start with it too, and a service starts with it and its `environment` entries.

Go's runtime reads `GODEBUG`, `GOTRACEBACK`, `GOGC`, `GOMEMLIMIT`, and `GOMAXPROCS` before the init's code runs. In the first image those five can turn on the runtime's trace output and change its garbage collection and its thread count, until that image executes itself. A release's binary is static, so the kernel alone loads it, whatever a variable such as `LD_PRELOAD` holds.

A `reexec` step executes the init again under the name `reexec`, with the number of the next step as its one argument. The kernel and an initrd's switch-root name the init by its path, so only a `reexec` step gives that name.

The init logs every line that a step wrote before it performs the next step, so the output of a step before a `reexec` or a `switch_root` step reaches the console. Where a process that the step left running holds the output open, the init goes on one second after the step ended and logs that process's later lines until its next image. The reaper waits the same second for the output of the service or helper whose end ends it.

In a rootless Podman container, a shell with umask 0 executed the init as PID 1 with the arguments `/etc/other.json` and `no_timer_check`. The init performed the steps of `/etc/confined.json`, and the step after a `reexec` step read `reexec 3` as PID 1's command line. PID 1, each service, and each helper read `Umask` 0022. A service as user 1001 made a file with mode 644 and a directory with mode 755. `/run/confined` kept mode 711, and the limiter's socket kept mode 600 (kernel 7.3.9, 2026-12-19).

In such a container, the init started with `GODEBUG`, `CONFINED_STEP`, `LD_PRELOAD`, and `PATH=/hostile` in its environment. A step, the image after a `reexec` step, each helper, and the reaper each read `PATH=/usr/sbin:/usr/bin` alone in their `environ` file, and a service read it with its own entry. The init logged all 20000 lines of a step before the `reexec` step that followed it (kernel 7.3.9, 2026-12-19).

## Documentation

- [A service's user and group](docs/service-user-and-group.md) covers a service's ids, the helpers' ids and filters, and the TCP port lists.
- [An init that drops its privileges](docs/privilege-drop.md) covers the `drop_privileges` table and the reaper.
- [The generator](docs/generator.md) covers what the generator derives and its reference cases.
- [Builds and releases](docs/builds-and-releases.md) covers the CI runs, the releases, the committed system call lists, and the daily run.
