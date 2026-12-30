# Destinations

A service's `destinations` list names the addresses and ports that its processes may connect and send to over TCP and UDP. With `"any"`, the service reaches any address. A service that can make an internet socket and leaves the setting out has every destination refused. With a list, every other destination fails with "Operation not permitted", loopback included, and an empty list permits none. It stands beside [the port lists](service-settings.md#the-confinement), which limit ports at every address.

```
{"name": "mail", "command": ["/usr/bin/mail"], "user_number": 2000, "group_number": 2000, "memory_max": "256M",
  "allowed_sockets": ["unix", "tcp4", "tcp6", "udp4", "udp6"],
  "destinations": ["resolvers", "tcp:public:443", "tcp:loopback:8080", "tcp:10.0.0.0/8:5432", "udp:[fd00::2]:123", "udp:public:*"]}
```

## The entries

An entry is `resolvers`, or a protocol (`tcp` or `udp`), the addresses, and a port from 1 to 65535, joined by colons. The port `*` stands for every port. The addresses are one of these:

- The entry may name an IPv4 address or prefix, such as `10.0.0.0/8`.
- The entry may name an IPv6 address or prefix in brackets, such as `[fd00::/8]`.
- The word `loopback` stands for `127.0.0.0/8` and `::1`.
- The word `public` stands for every IPv4 address and every IPv6 global unicast address outside the private, carrier-grade NAT, loopback, link-local, multicast, documentation, benchmarking, and other special-purpose ranges, and outside the IPv6 ranges that embed an IPv4 address. The machine's own public address counts as public. The [outbound proxy](service-settings.md#the-private-network-namespace) has its own definition of a public address.

An IPv4 entry also covers the IPv4-mapped form that an IPv6 socket uses, and an IPv6 prefix covers IPv6 addresses alone. The addresses `0.0.0.0` and `::`, which Linux connects to loopback, need an entry of their own.

`resolvers` stands for TCP and UDP port 53 of each `nameserver` line of the init's `/etc/resolv.conf`, and for none while the file is absent. The init reads the file at each start of the service and every 5 seconds, so a change that a DHCP client writes applies within 5 seconds.

The list names addresses alone, so a service that reaches hosts by name takes [an outbound proxy](service-settings.md#the-private-network-namespace).

## What the init requires

The init refuses a configuration whose list it cannot enforce. A service with `destinations` needs all of these:

- The service needs a `user_number` and a `group_number`, because user 0 can move itself to another cgroup.
- A list of `capabilities` may hold `CAP_IPC_LOCK`, `CAP_NET_BIND_SERVICE`, `CAP_SYS_NICE`, and `CAP_SYS_TIME` alone.
- The service needs `allowed_sockets`, which keeps out the raw and ICMP sockets that send past the programs. A packet socket sends past them too, so the init refuses the setting beside a `packet` entry in [`listen`](service-settings.md#the-sockets).
- The init needs a configuration without a `drop_privileges` table.

The init restarts the machine, and [the run mode](run.md) fails, when the kernel refuses the programs, as inside a user namespace or without `CAP_BPF`.

## How the init enforces a list

Before the first service, the init attaches eBPF programs to the cgroup above the services' cgroups: at each TCP and UDP `connect` and at each UDP send that names a destination, for IPv4 and IPv6. The programs look up the cgroup of the calling process, so a send on a socket that the service received, such as a `udp` socket of `listen`, is limited too. A send with TCP Fast Open passes the same programs, and [the default system call filter](defaults.md#the-system-call-filter) refuses io_uring.

A fifth program drops every IPv6 packet with a routing header, and every TCP or UDP packet over IPv4 with options, because a source route sends a packet to another host than the checked destination. It drops them from every process below that cgroup, once one service states `destinations`.

## What a list covers

- The programs judge a destination when a socket connects or a datagram names one. A connected socket keeps its destination, which holds for a socket that another process passes over a Unix socket and for a connection to a resolver that `/etc/resolv.conf` has since dropped.
- A UDP socket of `listen` answers the destinations of the list alone, so a UDP server with a list names its clients.
- The list covers outbound TCP and UDP. Accepted TCP connections, Unix sockets, and netlink pass outside it.
- In the run mode, the programs cover the sockets of the run's cgroup.
- A list covers its service's processes, and the service's limiters and proxy are outside it.
