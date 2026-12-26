# confined

<p><img src="docs/logo.svg" alt="The logo shows the Go gopher inside a ring." height="200"></p>

The ring represents the confinement that confined sets on a service and the kernel enforces.

<sub>[Renée French](https://reneefrench.blogspot.com/) designed the Go gopher, and [Takuya Ueda](https://github.com/golang-samples/gopher-vector) vectorized it ([CC BY 3.0](https://creativecommons.org/licenses/by/3.0/)). I added the ring.</sub>

confined is an init program that confines the services it starts, and a generator that derives each service's confinement. The d stands for daemon.

## Quickstart

You need Go, and Podman to run the init as PID 1 of a container.

1. Build the init and its commands:
   ```
   (cd init && CGO_ENABLED=0 go build -o ../build/ ./...)
   ```
2. Write a configuration with one service that runs as a user of its own (see [A service's settings](docs/service-settings.md)):
   ```
   cat > build/confined.json <<'EOF'
   {"services": [{"name": "hello", "command": ["/usr/bin/id"], "user_number": 1001, "group_number": 1001}]}
   EOF
   ```
3. Run the init as PID 1 with that configuration (see [How the init starts](docs/init-start.md)). It logs the line that `id` prints under the service's user and group numbers, and Ctrl-C stops it. The container holds `CAP_SYS_ADMIN`, with which the init makes the service's interprocess communication namespace:
   ```
   podman run --rm --systemd=always --cap-add=sys_admin -v ./build:/usr/lib/confined:ro,Z -v ./build/confined.json:/etc/confined.json:ro,Z registry.fedoraproject.org/fedora:45 /usr/lib/confined/init
   ```
4. Derive the system call filter of a program, here the subreaper's (see [An init that drops its privileges](docs/privilege-drop.md)):
   ```
   (cd generator && CGO_ENABLED=0 go build -o ../build/ ./go-system-calls ./allowed-system-calls)
   (cd init && ../build/go-system-calls ./subreaper) > build/subreaper.list
   build/allowed-system-calls "$(go env GOARCH)" build/subreaper.list
   ```

## Documentation

- [How the init starts](docs/init-start.md) covers the umask, the configuration's path, the environment, the `execute_again` step, the steps' output, and the kernel settings.
- [The configuration's steps](docs/steps.md) covers the members of `/etc/confined.json` and each step.
- [The defaults](docs/defaults.md) covers what every service and step gets without a setting, and how to go without it.
- [A service's settings](docs/service-settings.md) covers each setting of a service, its connection limiters, its private network namespace, and its confinement.
- [The run mode](docs/run.md) covers running services once on a running machine and in an image's root.
- [The packet filter](docs/packet-filter.md) covers the `packet_filter` table: the inbound port allowlist, the limits on a source, and the restricted addresses.
- [A service's user and group](docs/service-user-and-group.md) covers the user and group numbers of a service and of each helper.
- [An init that drops its privileges](docs/privilege-drop.md) covers the `drop_privileges` table and the subreaper.
- [The generator](docs/generator.md) covers what the generator derives and its hand-written confinements.
- [Builds](docs/builds.md) covers the Go release, the modules, the checks, and the committed system call lists.
- [CI on CodeCommit](docs/ci.md) covers the stack that checks each push and builds the next CI image from it.
- [Repository layout](docs/layout.md) names what each directory holds.
