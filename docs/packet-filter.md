# The packet filter

With a `packet_filter` table in the configuration, PID 1 attaches three eBPF programs before the first service: one to the inbound and one to the outbound packets of every network interface but loopback, and one to the root cgroup, which counts TCP connections. The init writes the programs itself and loads them with the `bpf` system call, so the machine needs only the `bpf` system call. A configuration looks like this:

```
"packet_filter": {
  "tcp_limits": [{"port": 443, "open_connections": 50}, {"port": 25, "open_connections": 20}],
  "syns_per_second": 100,
  "syn_burst": 200,
  "block_seconds": 600,
  "restricted_addresses": [{"address": "169.254.169.254", "services": ["updater"]}]
}
```

The programs attach to the interfaces that exist when the init attaches them, after the last step, and an interface that appears later goes unfiltered. Each interface of [`network_namespaces`](service-settings.md#the-network-namespaces-of-the-configuration) goes unfiltered too, because it lies outside the machine's network. They take a kernel of Linux 6.6 or later. The init restarts the machine when it cannot attach them, as inside a user namespace or on a machine with no interface but loopback. It refuses a `packet_filter` table beside a `drop_privileges` table, because PID 1 holds the programs attached.

## Inbound packets

The ports that take inbound traffic come from the services (see [A service's settings](service-settings.md)): each `tcp` and `udp` entry of `listen` without a network namespace, the port of each `limited_listen` address, and each port other than 0 of `bind_tcp_ports` and `bind_udp_ports` of a service without a `private_network_namespace` and a `network_namespace`. A service that binds a port itself therefore lists it. `udp_ports` of the table lists further UDP ports, each a different port from 1 to 65535, for sockets that the kernel alone holds, such as the port of a WireGuard interface of [`network_namespaces`](service-settings.md#the-network-namespaces-of-the-configuration). The filter drops packets to every other port.

The filter is stateless, so it judges each packet alone.

- It passes ARP, ICMP, and IPv4 fragments past the first.
- It passes each TCP segment that is part of a connection, and each connection request to one of the TCP ports. A connection request is a segment whose SYN flag alone is set among SYN, ACK, RST, and FIN.
- It passes each datagram to one of the UDP ports, to an ephemeral port of `net.ipv4.ip_local_port_range`, or from port 67 to port 68, as a DHCP server's answer.

It drops everything else, IPv6 and every IPv4 packet with options included. A segment that belongs to no connection reaches the kernel, which answers it with a reset, and an unsolicited datagram reaches a socket that a process bound to an ephemeral port.

## Limits on a source

`tcp_limits` lists TCP ports, each one of the ports above, with the `open_connections` that each source address may have open on the port at once, 1 or more. A source at the limit that requests another connection is blocked: for `block_seconds`, 0 or more, the filter drops its connection requests to every port of `tcp_limits`. The connections that are open stay open, and so do the ports without a limit. `block_seconds` stands together with `tcp_limits`.

`syns_per_second` and `syn_burst`, each 1 or more, together limit the connection requests that one source sends to the ports of `tcp_limits`: `syn_burst` at once, and `syns_per_second` a second after that. The filter drops a request past the rate and leaves the source unblocked, because a request can carry any source address.

The filter counts a connection from the moment it is established, and the source that passes its limit is blocked at its next request. A kernel that answers a flood of requests with SYN cookies keeps state for none of them.

## Source lists

`tcp_sources` lists TCP ports, each one of the ports above, with the `sources` that may reach it. A source is an IPv4 prefix, such as `192.0.2.0/24`, or `192.0.2.7/32` for one address:

```
"tcp_sources": [{"port": 7001, "sources": ["192.0.2.0/24", "198.51.100.7/32"]}]
```

The filter drops every TCP segment to such a port from another source. A port without an entry takes connection requests from any source. The lists of all ports hold up to 65536 prefixes together. A listed source still counts against the port's limit. The machine's own connections over loopback pass, and a source address is only as trustworthy as the network that carries it.

## Restricted addresses

[The metadata block](defaults.md#the-metadata-block) covers the instance metadata addresses. `restricted_addresses` lists IPv4 addresses, such as that of a time service, each with the `services` that may send packets to it. The filter drops every packet to the address from a socket of another cgroup, replies to connections that the address opened included, so it fits an address that only answers. It also passes a TCP segment without SYN and payload that comes from no cgroup, as the kernel sends the last ACK of a connection that it holds in its wait state. PID 1 allows a listed service's cgroup before each of its starts, because a cgroup that it removed and made anew, as [after a run](service-settings.md#the-cgroups) and after a launch that never executed its command, has another ID. Each listed name is a service without a `private_network_namespace` and a `network_namespace`, and an empty list blocks every service from the address. A step's processes run outside every listed cgroup, and the steps run before the filter attaches.

The filter knows a sender by the cgroup of its socket (see [The metadata block](defaults.md#the-metadata-block)). A service's Landlock domain and user keep it in its cgroup (see [The confinement](service-settings.md#the-confinement)).

## The log

Once a minute PID 1 logs, for each reason, how many packets the filter dropped since the last such line, with the last packet's address: its source inbound and its destination outbound. An inbound line names the destination port, and a line about a restricted address names the sending service.

In a QEMU virtual machine whose init held a configuration with this table, a client outside the machine reached the listed ports and got no answer from an unlisted one. Under a limit of two open connections its third connection to port 25 got no answer, and neither did its next one to port 80. One of two services reached a restricted address, and the other's connection timed out (kernel 7.3.10, 2026-12-23).

## Denied addresses of a cgroup

`Deny` of [`init/packet-filter/deny.go`](../init/packet-filter/deny.go) attaches to one cgroup, apart from the filter of this page, a program on the packets that its sockets send. It drops each packet to one of the given addresses, apart from TCP and UDP to port 53.
