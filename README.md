# confined

confined is an init program that confines the services it starts, and a generator that derives each service's confinement. The d stands for daemon.

- `init/` holds the init, which runs as PID 1. It performs the steps of `/etc/confined.json` in order, then starts and watches the services. That file is JSON written by hand, which the init reads with the standard library's decoder. It imports only Go's standard library, and `init/go.mod` lists no requirement. Each run of `.github/workflows/ci.yml` lists the packages that the module's commands compile in on each architecture and fails when one comes from another module. `init/dhcp-client/` holds the DHCP client it starts for the network. `init/reaper/` holds the command that takes its place under `drop_privileges`.
- `generator/` holds the generator, which derives the most constrained settings and SELinux policy under which a given program still does its work. It is a Go module of its own, because it reads programs through `golang.org/x/tools`.

For each program the generator reads the source, finds every operation the program can perform on the kernel, and writes the program's confinement: the settings the init applies when it starts the service, and an SELinux module (`.te` and `.fc`). A small configuration for each program supplies the facts its source does not hold: the path of its binary, its directories and what each is for, its ports, and any feature the binary contains that the program should be denied.

The first analyzer covers Go programs.

## How the init starts

The init sets its umask to 022 before anything else, so each step, helper, and service creates its files with no write bit for the group or for other users. A service that needs a stricter umask sets its own.

PID 1 reads `/etc/confined.json` whatever its arguments and its environment hold, because the kernel passes the words of its command line that it leaves unrecognized to the init. A test places its configuration at that path, with a bind mount or in a mount namespace of its own. A process other than PID 1 runs the init's binary only as the launch image of a service or a helper, and it ends with an error under other arguments.

The kernel also gives PID 1 an environment, which holds each `name=value` word of its command line that it leaves unrecognized. PID 1 executes itself once, as its first act, with an environment of `PATH=/usr/sbin:/usr/bin` alone. Every later image of the init starts with that environment, the image after a `reexec` step and the reaper included. A step and a helper start with it too, and a service starts with it and its `environment` entries.

Go's runtime reads `GODEBUG`, `GOTRACEBACK`, `GOGC`, `GOMEMLIMIT`, and `GOMAXPROCS` before the init's code runs. In the first image those five can turn on the runtime's trace output and change its garbage collection and its thread count, until that image executes itself. A release's binary is static, so the kernel alone loads it, whatever a variable such as `LD_PRELOAD` holds.

A `reexec` step executes the init again under the name `reexec`, with the number of the next step as its one argument. The kernel and an initrd's switch-root name the init by its path, so only a `reexec` step gives that name.

The init logs every line that a step wrote before it performs the next step, so the output of a step before a `reexec` or a `switch_root` step reaches the console. Where a process that the step left running holds the output open, the init goes on one second after the step ended and logs that process's later lines until its next image. The reaper waits the same second for the output of the service or helper whose end ends it.

In a rootless Podman container, a shell with umask 0 executed the init as PID 1 with the arguments `/etc/other.json` and `no_timer_check`. The init performed the steps of `/etc/confined.json`, and the step after a `reexec` step read `reexec 3` as PID 1's command line. PID 1, each service, and each helper read `Umask` 0022. A service as user 1001 made a file with mode 644 and a directory with mode 755. `/run/confined` kept mode 711, and the limiter's socket kept mode 600 (kernel 7.3.9, 2026-12-19).

In such a container, the init started with `GODEBUG`, `CONFINED_STEP`, `LD_PRELOAD`, and `PATH=/hostile` in its environment. A step, the image after a `reexec` step, each helper, and the reaper each read `PATH=/usr/sbin:/usr/bin` alone in their `environ` file, and a service read it with its own entry. The init logged all 20000 lines of a step before the `reexec` step that followed it (kernel 7.3.9, 2026-12-19).

## A service's user and group

A service that names a `user_id` and a `group_id` runs as that user and group, with an empty list of supplementary groups and with every capability set empty, the bounding set included. Both are numbers greater than 0, because the init takes each id as the configuration gives it. A service that names neither runs as user 0 with the capabilities and the bounding set of the init, which the DHCP client needs.

The init binds the sockets of a service and of its helpers, places each process in its cgroup, and joins its network namespace before the process takes its ids. A service or a connection limiter as another user therefore still receives a socket on a port below 1024. `owned_directories` lists the directories that the init makes before the start and gives to the service's user and group with mode 0700.

Each connection limiter and each outbound proxy runs as ids of its own: a `limited_listen` table and a `private_network` table with a `proxy_port` each name a `user_id` and a `group_id`, which the helper takes as a service takes its own. The init refuses a helper's `user_id` that a service or another helper holds, so a service and each helper reach one another through their sockets alone. The Unix socket between a limiter and its service belongs to the limiter with mode 0600.

Each helper runs under a system call filter: a `limited_listen` table and a `private_network` table with a `proxy_port` each name the `allowed_syscalls` of their helper, and the init refuses a configuration that leaves one out. `generator/init-system-calls/connection-limiter/` and `generator/init-system-calls/outbound-proxy/` hold the entry for each architecture, which the generator derives as it derives a service's:

```
(cd init && go-operations ./connection-limiter) > connection-limiter.list
allowed-syscalls arm64 connection-limiter.list
(cd init && go-operations ./outbound-proxy) > outbound-proxy.list
allowed-syscalls arm64 outbound-proxy.list
```

The two tables also take `connect_tcp_ports` and `bind_tcp_ports` for their helper.

An empty `connect_tcp_ports` list keeps a limiter that forwards to a Unix socket from every TCP connection, and a proxy's list holds the ports of its destinations.

Landlock's port rules pass every MPTCP socket, so a port list holds only where `net.mptcp.enabled` reads 0. The init writes that value in each private network it makes, and the machine's configuration sets it for the network that the init starts in. The launch stops with an error where a process with a port list would run with MPTCP on.

In a rootless Podman container whose PID 1 was the init, two services with different ids each read their own id on the `Uid` and `Gid` lines of `/proc/self/status` and an empty `Groups` line. `kill` from one to the other returned "Operation not permitted". Each wrote in its own directory and got "Permission denied" in the other's. A service as user 1001 answered on a passed socket of port 80. A service as user 1001 behind a limiter on port 80 and a proxy answered through the limiter and reached its one allowed destination through the proxy alone. The limiter, the proxy, and the service each read their own ids and an empty `Groups` line. Each read zero for `CapInh`, `CapPrm`, `CapEff`, `CapBnd`, and `CapAmb`, and `NoNewPrivs` 1. A service as user 0 read `CapBnd` 000001ffffffffff. `kill` between the service and each helper returned "Operation not permitted" in both directions. With the generator's lists for arm64, 84 system calls for the limiter and 86 for the proxy, each helper read `Seccomp` 2 and the same connections passed (kernel 7.3.9, 2026-12-19).

In such a container, a service inside a private network with `connect_tcp_ports` of 3128 and `bind_tcp_ports` of 8080 reached its proxy, bound port 8080, and got "permission denied" for a bind of port 8082 and a connection to port 8080 (kernel 7.3.9, 2026-12-19).

## An init that drops its privileges

With a `drop_privileges` table in its configuration, PID 1 holds privileges only while it sets the machine up. It performs the steps and starts every service once, each with its sockets, network namespace, cgroup, helpers, and confinement. It then empties its capability bounding set, clears its supplementary groups, and takes the `user_id` and `group_id` that the table names, each a number greater than 0. It empties its effective, permitted, inheritable, and ambient sets. It sets no-new-privileges and applies to itself the confinement that the table holds. It executes the reaper in its place, so the memory that held the configuration is gone. From then on PID 1 reaps children and copies the services' output to the console.

Once PID 1 holds no capability, the kernel restarts the machine when the reaper ends. When a service with `restart`, a connection limiter, or an outbound proxy ends, the reaper ends, the kernel panics because PID 1 ended, and `panic=10` on the kernel command line restarts the machine ten seconds later. A start that fails restarts the machine too, and the init refuses a service with `every_seconds`. Work that needs a privilege after the start runs as a service of its own, which holds that privilege from its start.

Give the table's `user_id` to the reaper alone, because a process that runs as the same user can trace the reaper and send it signals. The init refuses a service or a helper that names that `user_id`.

`generator/init-system-calls/reaper/` holds the reaper's `allowed_syscalls` entry for each architecture, which the generator derives as it derives a service's:

```
(cd init && go-operations ./reaper) > reaper.list
allowed-syscalls arm64 reaper.list
```

`allowed-syscalls` prints a JSON object whose one member is `allowed_syscalls`, a list of system call numbers, and the table takes that member beside its ids:

```
"drop_privileges": {
  "user_id": 990,
  "group_id": 990,
  "allowed_syscalls": [17, 19, 20]
}
```

The `.list` file that `go-operations` printed holds each call under the name that the program's source gives it. An empty `connect_tcp_ports` or `bind_tcp_ports` list in the table also keeps the reaper from TCP.

In a rootless Podman container whose PID 1 was the init, `/proc/1/status` read the table's ids on the `Uid` and `Gid` lines and an empty `Groups` line once the reaper ran. It read zero for `CapInh`, `CapPrm`, `CapEff`, `CapBnd`, and `CapAmb`, `NoNewPrivs` 1, and `Seccomp` 2, under the 79 system calls that the generator listed for arm64. The reaper logged the services' lines, left no zombie of children that ran as user 0 and as another user, and ended with status 1 when a service with `restart` ended and when a connection limiter was killed (kernel 7.3.9, 2026-12-19).

## Reference cases

`generator/reference/` holds, for each program, a confinement written by hand and tested on a running system. The generator's output for that program is compared with it.

- `generator/reference/wireguard-go/` holds the module and sandbox settings under which wireguard-go 0.0.20250522 created its interface, took a key, port, and peer from `wg`, completed a handshake, carried traffic, took an MTU change and a port change, and removed its socket on stop, with zero denials logged (Fedora 45, selinux-policy 45.33, enforcing, hidden denials shown, 2026-12-18).

## Builds and releases

`.github/workflows/ci.yml` tests `main` on each push and on each run that a request to GitHub's API starts, and it releases each tag. `aws/daily-workflow-runs.yaml` sends that request once a day. Every run first takes the newest version of every module that `init/` and `generator/` require, under the Go release that `go.mod` names. Go's checksum database checks each download. The same update runs locally in each of the two directories:

```
go get -u -t ./... && go mod tidy
```

Each run also runs `govulncheck` on both modules and fails when their code reaches a known vulnerability.

A release holds every command for arm64 and amd64. It also holds `generator-go.mod` and `generator-go.sum`, the module versions that the release was built from. A build with those two files in place of `generator/go.mod` and `generator/go.sum` takes the same versions.

`generator/init-system-calls/` holds what the generator prints for the init, the reaper, the connection limiter, and the outbound proxy on each architecture: the list of `go-operations` in a `.list` file, and the `allowed_syscalls` entry that `allowed-syscalls` derives from it in a `.json` file. The init's files lie in the directory itself and each other command's in a directory of its name. Each run writes the files again after the module update and fails with their diff when one changed. A module update that changes the generator's output therefore shows in the run. After a change to one of the four commands, these commands write the files again:

```
export CGO_ENABLED=0
(cd generator && go build -o ../build/ ./go-operations ./allowed-syscalls)
for command in . reaper connection-limiter outbound-proxy; do
  for architecture in arm64 amd64; do
    (cd init && GOARCH=$architecture ../build/go-operations ./$command > ../generator/init-system-calls/$command/$architecture.list)
    build/allowed-syscalls $architecture generator/init-system-calls/$command/$architecture.list > generator/init-system-calls/$command/$architecture.json
  done
done
```

## The daily run

`aws/daily-workflow-runs.yaml` is a CloudFormation template. Its stack makes one EventBridge rule for each repository in its `Repositories` parameter, and at 05:40 UTC each rule asks GitHub to start `ci.yml` on `main` of that repository. To deploy it:

1. Create a fine-grained GitHub token that reaches only the listed repositories and holds the Actions permission with read and write access.
2. Store the token in a Secrets Manager secret. This command reads the token from the terminal, so paste it and press Ctrl-D:

   ```
   aws secretsmanager create-secret \
     --name github-workflow-token \
     --secret-string file:///dev/stdin
   ```

3. Create the stack with the secret's name:

   ```
   aws cloudformation deploy --stack-name daily-workflow-runs --template-file aws/daily-workflow-runs.yaml \
     --parameter-overrides TokenSecretName=github-workflow-token --capabilities CAPABILITY_IAM CAPABILITY_AUTO_EXPAND
   ```

The token expires on the date GitHub gave it, and the daily runs stop then. CloudFormation reads the secret only when it creates or updates the connection, so store the next token in a secret of another name and run the deploy command with that name.
