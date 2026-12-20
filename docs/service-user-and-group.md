# A service's user and group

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
