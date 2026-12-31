# confined

<p><img src="docs/logo.svg" alt="The logo shows the Go gopher inside a ring." height="200"></p>

The ring represents the confinement that confined sets on a service and the kernel enforces.

<sub>[Renée French](https://reneefrench.blogspot.com/) designed the Go gopher, and [Takuya Ueda](https://github.com/golang-samples/gopher-vector) vectorized it ([CC BY 3.0](https://creativecommons.org/licenses/by/3.0/)). I added the ring.</sub>

confined is an init program that confines the services it starts, and a generator that derives the system call filters of Go programs. The d stands for daemon.

## Quickstart

You need Go, a Linux machine with systemd, and `/etc/subuid` and `/etc/subgid` entries for your user, which `useradd` makes on Fedora. [A service's settings](docs/service-settings.md) states the Landlock version that the lists of the service below take.

1. Clone [TOML-to-JSON](https://github.com/varuniyer/TOML-to-JSON) beside this repository, and build the init, its commands, and the generator's:
   ```
   (cd init && CGO_ENABLED=0 go build -o ../build/ ./...)
   (cd generator && CGO_ENABLED=0 go build -o ../build/ ./go-system-calls ./allowed-system-calls ./generate-configuration)
   ```
2. Write a configuration with one service that runs as a user of its own (see [A service's settings](docs/service-settings.md)), and convert it to the JSON that the init reads:
   ```
   cat > build/confined.toml <<'EOF'
   [[services]]
   name = "hello"
   command = ["/usr/bin/id"]
   user_number = 1001
   group_number = 1001
   wait = true
   memory_max = "64M"
   allowed_system_calls = "any"
   read_paths = ["/etc"]
   execute_paths = ["/usr"]
   disabled_defaults = ["executable_mapping_block"]
   EOF
   build/generate-configuration build/confined.toml > build/confined.json
   ```
3. Run the service once with the init's run mode (see [The run mode](docs/run.md)), as your own user. `systemd-run` delegates a cgroup to the run, and `unshare` makes the user namespace in which the init is user 0. The init logs the line that `id` prints under the service's user and group numbers:
   ```
   systemd-run --user --scope -p Delegate=yes unshare --map-root-user --map-auto sh -c 'exec build/init run build/confined.json "/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)"'
   ```
4. Derive the system call filter of a program, here the subreaper's (see [An init that drops its privileges](docs/privilege-drop.md)):
   ```
   (cd init && ../build/go-system-calls ./subreaper) > build/subreaper.list
   build/allowed-system-calls "$(go env GOARCH)" build/subreaper.list
   ```

## Documentation

- [How the init starts](docs/init-start.md) covers the umask, the configuration's path, the environment, the `execute_again` step, the steps' output, the kernel settings, and how the init stops the machine.
- [The configuration's steps](docs/steps.md) covers the members of `/etc/confined.json` and each step.
- [The defaults](docs/defaults.md) covers what every service and step gets without a setting, and how to go without it.
- [A service's settings](docs/service-settings.md) covers each setting of a service, its connection limiters, its private network namespace, the network namespaces of the configuration, and its confinement.
- [The run mode](docs/run.md) covers running services once on a running machine and in an image's root.
- [The packet filter](docs/packet-filter.md) covers the `packet_filter` table: the inbound port allowlist, the limits on a source, and the restricted addresses.
- [Destinations](docs/destinations.md) covers the `destinations` setting: the addresses and ports that a service may connect and send to.
- [A service's user and group](docs/service-user-and-group.md) covers the user and group numbers of a service and of each helper.
- [An init that drops its privileges](docs/privilege-drop.md) covers the `drop_privileges` table and the subreaper.
- [The generator](docs/generator.md) covers deriving a Go program's system calls and their arguments.
- [Kernel CVEs](docs/kernel-cves.md) covers matching a configuration against the kernel's published CVEs, and what a match means.
- [Builds](docs/builds.md) covers the Go release, the modules, the checks, and the committed system call lists.
- [CI on CodeCommit](docs/ci.md) covers the stack that checks each push and builds the next CI image from it.
- [Repository layout](docs/layout.md) names what each directory holds.
