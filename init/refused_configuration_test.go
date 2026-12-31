package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// Each configuration that the init refuses names a part of the reason.
func TestRefusal(t *testing.T) {
	helper := `"user_number": 2001, "group_number": 2001, "allowed_system_calls": [1]`
	limitedListenFragment := `"address": "192.0.2.1:80", "sources": ["192.0.2.0/24"], "connections_per_minute": 1, "open_connections": 1, "block_seconds": 1, ` + helper
	for text, reason := range map[string]string{
		`{"services": [{"name": "a", "command": ["/bin/true"], "user_number": 1001, "group_number": 1001, "owned_directories": ["/var/lib/a"], "limited_listen": [{` + limitedListenFragment + `}]}], "drop_privileges": {"user_number": 990, "group_number": 990}}`: "",
		`{"steps": [{"mount": {"source": "tmpfs", "target": "/tmp", "filesystem": "tmpfs"}, "run_command": ["/bin/true"]}]}`:                                                                                                                                         "step 0 sets the actions [mount run_command], and a step sets exactly one",
		`{"steps": [{"run_command": ["/bin/true"], "capabilities": ["CAP_SYS_ADMIN"], "devices": ["/dev/ptp0"], "disabled_defaults": ["metadata_block"]}]}`:                                                                                                          "",
		`{"steps": [{"execute_again": true, "capabilities": []}]}`:                                                                                                         "step 0: capabilities, devices, disabled_defaults, and the lists of a confinement stand with a run_command",
		`{"steps": [{"run_command": ["/bin/true"], "capabilities": ["CAP_NONE"]}]}`:                                                                                        `step 0: unknown capability "CAP_NONE"`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "devices": ["/dev/../etc/shadow"]}]}`:                                                                       `a: the device "/dev/../etc/shadow" is other than`,
		`{"services": [{"name": "a", "command": ["make"], "image_root": {"directory": "/srv/a"}, "disabled_defaults": ["private_devices"]}]}`:                              "a: an image_root always holds its own /proc, /sys, and /dev",
		`{"services": [{"name": "a", "command": ["make"], "image_root": {"directory": "srv/a"}}]}`:                                                                         `a: image_root: the path "srv/a" is other than`,
		`{"services": [{"name": "steps", "command": ["/bin/true"]}]}`:                                                                                                      "service 0: the name steps is the cgroup of the steps",
		`{"services": [{"name": "a", "command": ["/bin/true"], "disabled_defaults": ["writable_executable_memory_block"]}]}`:                                               "beside executable_mapping_block alone",
		`{"steps": [{"run_command": ["/bin/true"], "disabled_defaults": ["writable_executable_memory_block"]}]}`:                                                           "beside executable_mapping_block alone",
		`{"services": [{"name": "a", "command": ["/bin/true"], "disabled_defaults": ["seccomp"]}]}`:                                                                        `a: disabled_defaults takes system_call_filter, protected_paths, private_devices, metadata_block, executable_mapping_block, other_process_limits_block, writable_executable_memory_block, other_process_scheduling_block, unlike "seccomp"`,
		`{"steps": [{"execute_again": true}, {"timeout_seconds": 5}]}`:                                                                                                     "step 1 sets the actions [], and a step sets exactly one",
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["tcp:80", "udp:53"]}]}`:                                                                          "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["80"]}]}`:                                                                                        `a: the listen entry "80" is other than tcp:<port>, udp:<port>, or packet:ipv4:udp:<port>`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["packet:ipv4:udp:68", "packet:ipv4:udp:68"]}]}`:                                                  "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["packet:ipv4:udp:0"]}]}`:                                                                         `a: the listen entry "packet:ipv4:udp:0" is other than`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["packet:ipv4:udp:65536"]}]}`:                                                                     `a: the listen entry "packet:ipv4:udp:65536" is other than`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["packet:ipv6:udp:68"]}]}`:                                                                        `a: the listen entry "packet:ipv6:udp:68" is other than`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["packet:ipv4"]}]}`:                                                                               `a: the listen entry "packet:ipv4" is other than`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["sctp:80"]}]}`:                                                                                   `a: the listen entry "sctp:80" is other than`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["tcp:192.0.2.1:80"]}]}`:                                                                          `a: the listen entry "tcp:192.0.2.1:80" is other than`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["udp:0"]}]}`:                                                                                     `a: the listen entry "udp:0" is other than`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["unix:/run/a/socket", "tcp:80", "udp:80"]}]}`:                                                    "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["unix:/` + strings.Repeat("a", 106) + `"]}]}`:                                                    "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["unix:/` + strings.Repeat("a", 107) + `"]}]}`:                                                    `is other than tcp:<port>`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["unix:run/socket"]}]}`:                                                                           `a: the listen entry "unix:run/socket" is other than`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["unix:@abstract"]}]}`:                                                                            `a: the listen entry "unix:@abstract" is other than`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["unix:/run//socket"]}]}`:                                                                         `a: the listen entry "unix:/run//socket" is other than`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["unix:/"]}]}`:                                                                                    `a: the listen entry "unix:/" is other than`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["unix:/run/confined/a-0.sock"]}]}`:                                                               `lies in /run/confined`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["unix:/run/socket", "unix:/run/socket"]}]}`:                                                      `a: the listen entry "unix:/run/socket" names the socket of an earlier entry`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["unix:/run/socket"]}, {"name": "b", "command": ["/bin/true"], "listen": ["unix:/run/socket"]}]}`: `b: the listen entry "unix:/run/socket" names the socket of an earlier entry`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["tcp:80", "tcp:080"]}]}`:                                                                         `a: the listen entry "tcp:080" names the socket of an earlier entry`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "limited_listen": [{"address": "192.0.2.1:80", "sources": ["192.0.2.0/24"], "connections_per_minute": 1, "open_connections": 1, "block_seconds": 0, "user_number": 2001, "group_number": 2001, "allowed_system_calls": [1]}]}]}`:                                                   "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "limited_listen": [{"address": ":80", "sources": ["192.0.2.0/24"], "connections_per_minute": 1, "open_connections": 1, "block_seconds": 0, "user_number": 2001, "group_number": 2001, "allowed_system_calls": [1]}]}]}`:                                                            "a: the limited_listen address \":80\" is other than an IPv4 address",
		`{"services": [{"name": "a", "command": ["/bin/true"], "limited_listen": [{"address": "192.0.2.1:0", "sources": ["192.0.2.0/24"], "connections_per_minute": 1, "open_connections": 1, "block_seconds": 0, "user_number": 2001, "group_number": 2001, "allowed_system_calls": [1]}]}]}`:                                                    "a: the limited_listen address \"192.0.2.1:0\" is other than",
		`{"services": [{"name": "a", "command": ["/bin/true"], "limited_listen": [{"address": "[2001:db8::1]:80", "sources": ["192.0.2.0/24"], "connections_per_minute": 1, "open_connections": 1, "block_seconds": 0, "user_number": 2001, "group_number": 2001, "allowed_system_calls": [1]}]}]}`:                                               "a: the limited_listen address \"[2001:db8::1]:80\" is other than",
		`{"services": [{"name": "a", "command": ["/bin/true"], "limited_listen": [{"address": "192.0.2.1:80", "sources": ["192.0.2.0/24"], "connections_per_minute": 1, "open_connections": 1, "block_seconds": 0, "user_number": 2001, "group_number": 2001, "allowed_system_calls": [1], "service_address": "localhost:8080"}]}]}`:              "a: the limited_listen address \"localhost:8080\" is other than",
		`{"services": [{"name": "a", "command": ["/bin/true"], "limited_listen": [{"address": "192.0.2.1:80", "sources": [], "connections_per_minute": 1, "open_connections": 1, "block_seconds": 0, "user_number": 2001, "group_number": 2001, "allowed_system_calls": [1]}]}]}`:                                                                 "a: the limited_listen table of 192.0.2.1:80 needs one source or more",
		`{"services": [{"name": "a", "command": ["/bin/true"], "limited_listen": [{"address": "192.0.2.1:80", "connections_per_minute": 1, "open_connections": 1, "block_seconds": 0, "user_number": 2001, "group_number": 2001, "allowed_system_calls": [1]}]}]}`:                                                                                "a: the limited_listen table of 192.0.2.1:80 needs one source or more",
		`{"services": [{"name": "a", "command": ["/bin/true"], "limited_listen": [{"address": "192.0.2.1:80", "sources": ["192.0.2.7"], "connections_per_minute": 1, "open_connections": 1, "block_seconds": 0, "user_number": 2001, "group_number": 2001, "allowed_system_calls": [1]}]}]}`:                                                      "a: the limited_listen source \"192.0.2.7\" is other than an address, a slash, and a prefix length",
		`{"services": [{"name": "a", "command": ["/bin/true"], "limited_listen": [{"address": "192.0.2.1:80", "sources": ["192.0.2.0/24"], "connections_per_minute": 0, "open_connections": 1, "block_seconds": 0, "user_number": 2001, "group_number": 2001, "allowed_system_calls": [1]}]}]}`:                                                   "a: the limited_listen table of 192.0.2.1:80 needs connections_per_minute and open_connections of 1 or more",
		`{"services": [{"name": "a", "command": ["/bin/true"], "limited_listen": [{"address": "192.0.2.1:80", "sources": ["192.0.2.0/24"], "connections_per_minute": 1, "block_seconds": 0, "user_number": 2001, "group_number": 2001, "allowed_system_calls": [1]}]}]}`:                                                                          "a: the limited_listen table of 192.0.2.1:80 needs",
		`{"services": [{"name": "a", "command": ["/bin/true"], "limited_listen": [{"address": "192.0.2.1:80", "sources": ["192.0.2.0/24"], "connections_per_minute": 1, "open_connections": 1, "block_seconds": -1, "user_number": 2001, "group_number": 2001, "allowed_system_calls": [1]}]}]}`:                                                  "a: the limited_listen table of 192.0.2.1:80 needs",
		`{"services": [{"name": "a", "command": ["/bin/true"], "private_network_namespace": {}, "limited_listen": [{"address": "192.0.2.1:80", "service_address": "127.0.0.1:8080", "sources": ["192.0.2.0/24"], "connections_per_minute": 1, "open_connections": 1, "user_number": 2001, "group_number": 2001, "allowed_system_calls": [1]}]}]}`: "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "limited_listen": [{"address": "192.0.2.1:80", "service_address": "127.0.0.1:8080", "sources": ["192.0.2.0/24"], "connections_per_minute": 1, "open_connections": 1, "user_number": 2001, "group_number": 2001, "allowed_system_calls": [1]}]}]}`:                                  "a: the service_address 127.0.0.1:8080 needs a private_network_namespace",
		`{"services": [{"name": "a", "command": ["/bin/true"], "private_network_namespace": {"proxy_port": 3128, "destinations": ["example.org:443"], "user_number": 2001, "group_number": 2001, "allowed_system_calls": [1]}}]}`:                                                                                                                 "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "private_network_namespace": {"proxy_port": 3128, "user_number": 2001, "group_number": 2001, "allowed_system_calls": [1]}}]}`:                                                                                                                                                      "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "private_network_namespace": {"destinations": ["example.org:443"]}}]}`:                                                                                                                                                                                                             "a: destinations needs a proxy_port",
		`{"services": [{"name": "a", "command": ["/bin/true"], "private_network_namespace": {"proxy_port": 0, "destinations": ["example.org:443"], "user_number": 2001, "group_number": 2001, "allowed_system_calls": [1]}}]}`:                                                                                                                    "a: the proxy_port 0 is outside 1 to 65535",
		`{"services": [{"name": "a", "command": ["/bin/true"], "private_network_namespace": {"proxy_port": 65536, "destinations": ["example.org:443"], "user_number": 2001, "group_number": 2001, "allowed_system_calls": [1]}}]}`:                                                                                                                "a: the proxy_port 65536 is outside 1 to 65535",
		`{"services": [{"name": "a", "command": ["/bin/true"], "private_network_namespace": {"proxy_port": 3128, "destinations": ["example.org"], "user_number": 2001, "group_number": 2001, "allowed_system_calls": [1]}}]}`:                                                                                                                     "a: the destination \"example.org\" is other than a host, a colon, and a port",
		`{"services": [{"name": "a", "command": ["/bin/true"], "private_network_namespace": {"proxy_port": 3128, "destinations": [":443"], "user_number": 2001, "group_number": 2001, "allowed_system_calls": [1]}}]}`:                                                                                                                            "a: the destination \":443\" is other than",
		`{"services": [{"name": "a", "command": ["/bin/true"], "private_network_namespace": {"proxy_port": 3128, "destinations": ["example.org:https"], "user_number": 2001, "group_number": 2001, "allowed_system_calls": [1]}}]}`:                                                                                                               "a: the destination \"example.org:https\" is other than",
		`{"services": [{"name": "a", "command": ["/bin/true"], "private_network_namespace": {"proxy_port": 3128, "destinations": ["https://example.org:443"], "user_number": 2001, "group_number": 2001, "allowed_system_calls": [1]}}]}`:                                                                                                         "a: the destination \"https://example.org:443\" is other than",
		`{"steps": [{"mount": {"source": "tmpfs", "target": "/tmp", "filesystem": "tmpfs", "mount_flags": ["nosuid", "nodev"]}}]}`:                                                                                                                                                                                                                "",
		`{"steps": [{"execute_again": true}, {"mount": {"source": "tmpfs", "target": "/tmp", "filesystem": "tmpfs", "mount_flags": ["nosuid", "noatime"]}}]}`:                                                                                                                                                                                     `step 1: unknown mount flag "noatime"`,
		`{"steps": [{"partition": {"partition_table_name": "var", "target": "/var", "filesystem": "ext4", "mount_flags": ["rw"]}}]}`:                                                                                                                                                                                                              `step 0: unknown mount flag "rw"`,
		`{"steps": [{"run_command": ["/bin/true"], "timeout_seconds": 1}], "services": [{"name": "a", "command": ["/bin/true"], "every_seconds": 1}]}`:                                                                                                                                                                                            "",
		`{"steps": [{"run_command": ["/bin/true"], "timeout_seconds": 0}]}`:                                      "step 0: timeout_seconds is 1 or more",
		`{"services": [{"name": "a", "command": ["/bin/true"], "every_seconds": 0}]}`:                            "a: every_seconds is 1 or more",
		`{"services": [{"name": "a", "command": ["/bin/true"], "every_seconds": -5}]}`:                           "a: every_seconds is 1 or more",
		`{"services": [{"name": "a.b_c-1", "command": ["/bin/true"]}, {"name": "a", "command": ["/bin/true"]}]}`: "",
		`{"services": [{"command": ["/bin/true"]}]}`:                                                             `service 0: a name starts with a letter or a digit and goes on with letters, digits, '.', '_', and '-', unlike ""`,
		`{"services": [{"name": "a", "command": ["/bin/true"]}, {"name": "../a", "command": ["/bin/true"]}]}`:    `'-', unlike "../a"`,
		`{"services": [{"name": "a", "command": ["/bin/true"]}, {"name": "a", "command": ["/bin/true"]}]}`:       "service 1: the name a belongs to an earlier service",
		`{"services": [{"name": "a"}]}`: "a: a service needs a command",
		`{"services": [{"name": "a", "command": ["/bin/true"], "arguments_file": "/run/a", "capabilities": []}, {"name": "b", "command": ["/bin/true"], "capabilities": ["CAP_CHOWN", "CAP_CHECKPOINT_RESTORE"]}]}`:     "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "arguments_file": "run/a"}]}`:                                                                                                                            `a: the arguments_file "run/a" is other than an absolute path`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "capabilities": ["net_admin"]}]}`:                                                                                                                        `a: unknown capability "net_admin"`,
		`{"services": [{"name": "a", "command": []}]}`:                                                                                                                                                                  "a: a service needs a command",
		`{"services": [{"name": "a", "command": ["/bin/true"], "memory_max": "max"}, {"name": "b", "command": ["/bin/true"], "memory_max": "512M"}, {"name": "c", "command": ["/bin/true"], "memory_max": "1048576"}]}`: "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "memory_max": "512MB"}]}`:                                                                                                                                `a: memory_max holds max or a number of bytes with at most one suffix of K, M, G, T, P, and E, unlike "512MB"`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "memory_max": ""}]}`:                                                                                                                                     `unlike ""`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "memory_max": "1.5G"}]}`:                                                                                                                                 `unlike "1.5G"`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "connect_tcp_ports": [0, 443, 65535], "bind_tcp_ports": []}]}`:                                                                                           "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "read_paths": ["/etc"], "write_paths": [], "execute_paths": ["/usr"]}]}`:                                                                                 "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "allowed_system_calls": [1], "allowed_sockets": ["unix", "netlink", "tcp4", "tcp6", "udp4", "udp6"]}]}`:                                                  "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "allowed_sockets": [], "connect_udp_ports": [53], "bind_udp_ports": [0]}]}`:                                                                              "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "allowed_system_calls": [1], "allowed_sockets": ["raw"]}]}`:                                                                                              `a: unknown socket "raw"`,
		`{"drop_privileges": {"user_number": 990, "group_number": 990, "allowed_sockets": []}}`:                                                                                                                         "drop_privileges: the table holds allowed_sockets, and the subreaper makes no socket",
		`{"services": [{"name": "a", "command": ["/bin/true"], "outside_domains": true}]}`:                                                                                                                              "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "outside_domains": true, "capabilities": ["CAP_SYS_PTRACE"]}]}`:                                                                                          "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "outside_domains": true, "read_paths": []}]}`:                                                                                                            "a: outside_domains is for a service of user 0",
		`{"services": [{"name": "a", "command": ["/bin/true"], "write_paths": ["var"]}]}`:                                                                                                                               `a: the path "var" is other than an absolute path`,
		`{"drop_privileges": {"user_number": 990, "group_number": 990, "read_paths": []}}`:                                                                                                                              "drop_privileges: the table holds a path list, and the subreaper reaches its own file alone",
		`{"services": [{"name": "a", "command": ["/bin/true"], "connect_tcp_ports": [443, 65536]}]}`:                                                                                                                    "a: the port 65536 is outside 0 to 65535",
		`{"drop_privileges": {"user_number": 990, "group_number": 990, "bind_tcp_ports": [70000]}}`:                                                                                                                     "drop_privileges: the table holds a port list, and the subreaper runs under empty ones",
		`{"services": [{"name": "a", "command": ["/bin/true"], "allowed_system_calls": [1]}]}`:                                                                                                                          "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "allowed_system_calls": []}]}`:                                                                                                                           "a: allowed_system_calls needs one number or more",
		`{"services": [{"name": "a", "command": ["/bin/true"], "limited_listen": [{"address": "192.0.2.1:80", "sources": ["192.0.2.0/24"], "connections_per_minute": 1, "open_connections": 1, "user_number": 2001, "group_number": 2001, "allowed_system_calls": []}]}]}`:                                                          "a: the limited_listen table of 192.0.2.1:80: allowed_system_calls needs one number or more",
		`{"services": [{"name": "a", "command": ["/bin/true"], "private_network_namespace": {"proxy_port": 3128, "user_number": 2001, "group_number": 2001, "allowed_system_calls": []}}]}`:                                                                                                                                         "a: private_network_namespace: allowed_system_calls needs one number or more",
		`{"drop_privileges": {"user_number": 990, "group_number": 990, "allowed_system_calls": []}}`:                                                                                                                                                                                                                                "drop_privileges: allowed_system_calls needs one number or more",
		`{"services": [{"name": "a", "command": ["/bin/true"], "allowed_system_calls": [0, 1, 2147483647]}]}`:                                                                                                                                                                                                                       "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "allowed_system_calls": [1, -1]}]}`:                                                                                                                                                                                                                                  "a: the system call number -1 is outside 0 to 2147483647",
		`{"drop_privileges": {"user_number": 990, "group_number": 990, "allowed_system_calls": [4294967297]}}`:                                                                                                                                                                                                                      "drop_privileges: the system call number 4294967297 is outside 0 to 2147483647",
		`{"services": [{"name": "a", "command": ["/bin/true"], "user_number": 1001, "group_number": 1001, "owned_directories": ["/var/lib/a", "/var/lib/a/b"]}, {"name": "b", "command": ["/bin/true"], "user_number": 1002, "group_number": 1002, "owned_directories": ["/var/lib/ab"]}]}`:                                         "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "user_number": 1001, "group_number": 1001, "owned_directories": ["/var/lib/a"]}, {"name": "b", "command": ["/bin/true"], "user_number": 1002, "group_number": 1002, "owned_directories": ["/var/lib/a/b"]}]}`:                                                        "b: the owned directory /var/lib/a/b lies in the owned directory /var/lib/a of a",
		`{"services": [{"name": "a", "command": ["/bin/true"], "user_number": 1001, "group_number": 1001, "owned_directories": ["/var/lib/a"]}, {"name": "b", "command": ["/bin/true"], "user_number": 1002, "group_number": 1002, "owned_directories": ["/var/lib/a"]}]}`:                                                          "a: the owned directory /var/lib/a lies in the owned directory /var/lib/a of b",
		`{"services": [{"name": "a", "command": ["/bin/true"], "user_number": 1001, "group_number": 1001, "owned_directories": ["var/lib/a"]}]}`:                                                                                                                                                                                    `a: the owned directory "var/lib/a" is other than an absolute path`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "user_number": 1001, "group_number": 1001, "owned_directories": ["/var/lib/../a"]}]}`:                                                                                                                                                                                `a: the owned directory "/var/lib/../a" is other than an absolute path`,
		`{"services": [{"name": "web", "command": ["/bin/true"], "private_network_namespace": {"proxy_port": 3128, "user_number": 2001, "group_number": 2001, "allowed_system_calls": [1]}}, {"name": "web-proxy", "command": ["/bin/true"]}]}`:                                                                                     "web-proxy: the name is the cgroup of a helper of the service web",
		`{"services": [{"name": "web-limiter-0", "command": ["/bin/true"]}, {"name": "web", "command": ["/bin/true"], "limited_listen": [{"address": "192.0.2.1:443", "sources": ["192.0.2.0/24"], "connections_per_minute": 1, "open_connections": 1, "user_number": 2001, "group_number": 2001, "allowed_system_calls": [1]}]}]}`: "web-limiter-0: the name is the cgroup of a helper of the service web",
		`{"services": [{"name": "web", "command": ["/bin/true"]}, {"name": "web-proxy", "command": ["/bin/true"]}, {"name": "web-limiter-0", "command": ["/bin/true"]}]}`:                                                                                                                                                           "",
		`{"services": [{"name": "init", "command": ["/bin/true"]}]}`:                                                                                                     "service 0: the name init is the cgroup of the init",
		`{"drop_privileges": {"user_number": 990, "group_number": 990, "connect_tcp_ports": []}}`:                                                                        "drop_privileges: the table holds a port list, and the subreaper runs under empty ones",
		`{"drop_privileges": {"user_number": 0, "group_number": 990}}`:                                                                                                   "drop_privileges needs",
		`{"services": [{"name": "a", "command": ["/bin/true"], "every_seconds": 5}], "drop_privileges": {"user_number": 990, "group_number": 990}}`:                      "a: every_seconds needs",
		`{"services": [{"name": "a", "command": ["/bin/true"], "user_number": 1001}]}`:                                                                                   "a: a service names a user_number and a group_number",
		`{"services": [{"name": "a", "command": ["/bin/true"], "owned_directories": ["/var/lib/a"]}]}`:                                                                   "a: owned_directories needs",
		`{"services": [{"name": "a", "command": ["/bin/true"], "user_number": 990, "group_number": 990}], "drop_privileges": {"user_number": 990, "group_number": 990}}`: "a: user_number 990 belongs to the subreaper",
		`{"services": [{"name": "a", "command": ["/bin/true"], "limited_listen": [{"address": "192.0.2.1:80", "sources": ["192.0.2.0/24"], "connections_per_minute": 1, "open_connections": 1, "block_seconds": 0, "allowed_system_calls": [1]}]}]}`: "a: each limited_listen and each private_network_namespace with a proxy_port names a user_number",
		`{"services": [{"name": "a", "command": ["/bin/true"], "private_network_namespace": {"proxy_port": 3128, "destinations": ["example.org:443"], "user_number": 2001, "group_number": 2001}}]}`:                                                 "names the allowed_system_calls",
		`{"services": [{"name": "a", "command": ["/bin/true"], "user_number": 2001, "group_number": 2001, "limited_listen": [{` + limitedListenFragment + `}]}]}`:                                                                                    "a: the user_number 2001 of a helper belongs to the service a",
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["tcp:80"]}], "packet_filter": {"tcp_limits": [{"port": 80, "open_connections": 1}], "syns_per_second": 1, "syn_burst": 1, "block_seconds": 0}}`:                            "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["tcp:80"]}], "packet_filter": {}}`:                                                                                                                                         "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["tcp:80"]}], "packet_filter": {"tcp_sources": [{"port": 80, "sources": ["192.0.2.0/24"]}]}}`:                                                                               "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["tcp:80"]}], "packet_filter": {"tcp_sources": [{"port": 81, "sources": ["192.0.2.0/24"]}]}}`:                                                                               "unlike port 81",
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["tcp:80"]}], "packet_filter": {"tcp_sources": [{"port": 80, "sources": ["192.0.2.0/24"]}, {"port": 80, "sources": ["192.0.2.0/24"]}]}}`:                                    "unlike port 80",
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["tcp:80"]}], "packet_filter": {"tcp_sources": [{"port": 80, "sources": []}]}}`:                                                                                             "unlike port 80",
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["tcp:80"]}], "packet_filter": {"tcp_sources": [{"port": 80, "sources": ["2001:db8::/32"]}]}}`:                                                                              "unlike port 80",
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["tcp:80"]}], "packet_filter": {"tcp_limits": [{"port": 81, "open_connections": 1}], "block_seconds": 0}}`:                                                                  "unlike port 81 with 1",
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["tcp:80"]}], "packet_filter": {"tcp_limits": [{"port": 80, "open_connections": 0}], "block_seconds": 0}}`:                                                                  "unlike port 80 with 0",
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["tcp:80"]}], "packet_filter": {"tcp_limits": [{"port": 80, "open_connections": 1}, {"port": 80, "open_connections": 2}], "block_seconds": 0}}`:                             "unlike port 80 with 2",
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["tcp:80"]}], "packet_filter": {"tcp_limits": [{"port": 80, "open_connections": 1}]}}`:                                                                                      "block_seconds is 0 or more and stands together with tcp_limits",
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["tcp:80"]}], "packet_filter": {"syns_per_second": 1, "syn_burst": 1}}`:                                                                                                     "syns_per_second and syn_burst",
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["tcp:80"]}], "packet_filter": {"tcp_limits": [{"port": 80, "open_connections": 1}], "block_seconds": 0, "syns_per_second": 1}}`:                                            "syns_per_second and syn_burst",
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["tcp:80"]}], "packet_filter": {"restricted_addresses": [{"address": "169.254.169.254", "services": ["a"]}]}}`:                                                              "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["tcp:80"]}], "packet_filter": {"restricted_addresses": [{"address": "fd00:ec2::254", "services": ["a"]}]}}`:                                                                "is other than an IPv4 address",
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["tcp:80"]}], "packet_filter": {"restricted_addresses": [{"address": "169.254.169.254", "services": ["b"]}]}}`:                                                              "which is no service in the machine's network",
		`{"packet_filter": {}, "drop_privileges": {"user_number": 990, "group_number": 990}}`:                                                                                                                                                        "packet_filter needs an init that keeps its privileges",

		`{"network_namespaces": [{"name": "tunnel", "interfaces": [{"name": "wg0", "type": "wireguard"}]}], "services": [{"name": "a", "command": ["/bin/true"], "network_namespace": "tunnel", "listen": ["tcp:tunnel:443", "udp:tunnel:443", "tcp:443"]}]}`: "",
		`{"network_namespaces": [{"name": "tunnel"}], "services": [{"name": "a", "command": ["/bin/true"], "listen": ["tcp:other:443"]}]}`:                                                                                                                    `a: the listen entry "tcp:other:443" is other than`,
		`{"network_namespaces": [{"name": "tunnel"}], "services": [{"name": "a", "command": ["/bin/true"], "listen": ["tcp::443"]}]}`:                                                                                                                         `a: the listen entry "tcp::443" is other than`,
		`{"network_namespaces": [{"name": "tunnel"}], "services": [{"name": "a", "command": ["/bin/true"], "listen": ["unix:tunnel:/run/a"]}]}`:                                                                                                               `a: the listen entry "unix:tunnel:/run/a" is other than`,
		`{"network_namespaces": [{"name": "tunnel"}], "services": [{"name": "a", "command": ["/bin/true"], "listen": ["tcp:tunnel:443", "tcp:tunnel:0443"]}]}`:                                                                                                `a: the listen entry "tcp:tunnel:0443" names the socket of an earlier entry`,
		`{"network_namespaces": [{"name": "tunnel"}, {"name": "tunnel"}]}`:                                                                                                                                                                                    `network namespace 1: a name starts with`,
		`{"network_namespaces": [{"name": "a tunnel"}]}`:                                                                                                                                                                                                           `network namespace 0: a name starts with`,
		`{"network_namespaces": [{"name": "tunnel", "interfaces": [{"name": "lo", "type": "dummy"}]}]}`:                                                                                                                                                            `network namespace tunnel: an interface has a type and a name`,
		`{"network_namespaces": [{"name": "tunnel", "interfaces": [{"name": "wg0", "type": "wireguard"}, {"name": "wg0", "type": "wireguard"}]}]}`:                                                                                                                 `network namespace tunnel: an interface has a type and a name`,
		`{"network_namespaces": [{"name": "tunnel", "interfaces": [{"name": "a-name-of-16-byt", "type": "dummy"}]}]}`:                                                                                                                                              `network namespace tunnel: an interface has a type and a name`,
		`{"network_namespaces": [{"name": "tunnel", "interfaces": [{"name": "wg0"}]}]}`:                                                                                                                                                                            `network namespace tunnel: an interface has a type and a name`,
		`{"network_namespaces": [{"name": "tunnel"}], "services": [{"name": "a", "command": ["/bin/true"], "network_namespace": "other"}]}`:                                                                                                                        `a: network_namespace holds a name of network_namespaces`,
		`{"network_namespaces": [{"name": "tunnel"}], "services": [{"name": "a", "command": ["/bin/true"], "network_namespace": "tunnel", "private_network_namespace": {}}]}`:                                                                                      `a: network_namespace holds a name of network_namespaces`,
		`{"network_namespaces": [{"name": "tunnel"}], "services": [{"name": "a", "command": ["/bin/true"], "network_namespace": "tunnel", "outside_domains": true}]}`:                                                                                              `a: outside_domains is for a service of user 0`,
		`{"network_namespaces": [{"name": "tunnel"}], "services": [{"name": "a", "command": ["/bin/true"], "network_namespace": "tunnel", "listen": ["tcp:80"]}], "packet_filter": {"restricted_addresses": [{"address": "169.254.169.254", "services": ["a"]}]}}`: `which is no service in the machine's network`,

		`{"packet_filter": {"udp_ports": [443, 51820]}}`: "",
		`{"packet_filter": {"udp_ports": [0]}}`:          "packet_filter: each udp_ports entry is a different port from 1 to 65535, unlike 0",
		`{"packet_filter": {"udp_ports": [65536]}}`:      "unlike 65536",
		`{"packet_filter": {"udp_ports": [443, 443]}}`:   "unlike 443",
	} {
		var decoded configuration
		if err := json.Unmarshal([]byte(text), &decoded); err != nil {
			t.Fatal(text, err)
		}
		refusal := decoded.refusal()
		if reason == "" && refusal != nil || reason != "" && (refusal == nil || !strings.Contains(refusal.Error(), reason)) {
			t.Errorf("the init answered %s with %v", text, refusal)
		}
	}
}

func TestRefusalHoldsUserAndGroupNumbersToThoseThatTheKernelTakesWhole(t *testing.T) {
	for text, reason := range map[string]string{
		`{"services": [{"name": "a", "command": ["/bin/true"], "user_number": 4294967294, "group_number": 4294967294}]}`: "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "user_number": 4294967296, "group_number": 1001}]}`:       "a: a service names a user_number and a group_number from 1 to 4294967294",
		`{"services": [{"name": "a", "command": ["/bin/true"], "user_number": 1001, "group_number": 4294967295}]}`:       "a: a service names a user_number and a group_number from 1 to 4294967294",
		`{"drop_privileges": {"user_number": 4294967296, "group_number": 990, "allowed_system_calls": [1]}}`:             "drop_privileges needs a user_number and a group_number from 1 to 4294967294",
	} {
		var decoded configuration
		if err := json.Unmarshal([]byte(text), &decoded); err != nil {
			t.Fatal(text, err)
		}
		if refusal := decoded.refusal(); reason == "" && refusal != nil || reason != "" && (refusal == nil || !strings.Contains(refusal.Error(), reason)) {
			t.Errorf("the init answered %s with %v", text, refusal)
		}
	}
}

func TestInitAcceptsTheConfigurationOfTheCIImage(t *testing.T) {
	skipDenyByDefault = false
	t.Cleanup(func() { skipDenyByDefault, loaded = true, configuration{} })
	generate := exec.Command("go", "run", "./generate-configuration", "../ci/confined.toml")
	generate.Dir, generate.Stderr = "../generator", os.Stderr
	generated, err := generate.Output()
	if err != nil {
		t.Fatal(err)
	}
	path := t.TempDir() + "/confined.json"
	if err := os.WriteFile(path, generated, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := load(path); err != nil {
		t.Error(err)
	}
}

func TestLoadRefusesWhatWouldLiftAConfinement(t *testing.T) {
	t.Cleanup(func() { loaded = configuration{} })
	service := `"name": "a", "command": ["/bin/true"]`
	for text, reason := range map[string]string{
		`{"services": [{` + service + `, "read_paths": []}]}`:                      "",
		`{"services": [{` + service + `, "read_paths": [], "read_paths": ["/"]}]}`: `duplicate object member name "read_paths"`,
		`{"services": [{` + service + `, "read_paths": [], "Read_Paths": ["/"]}]}`: `unknown object member name "Read_Paths"`,
		`{"services": [{` + service + `, "read_paths": null}]}`:                    "/services/0/read_paths: null stands where a value belongs",
		`{"services": [{` + service + `, "allowed_system_calls": null}]}`:          "null stands where a value belongs",
		`{"services": [{` + service + `}]} {"services": []}`:                       "after top-level value",
	} {
		file := t.TempDir() + "/confined.json"
		if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		loaded = configuration{}
		err := load(file)
		if reason == "" && err != nil || reason != "" && (err == nil || !strings.Contains(err.Error(), reason)) {
			t.Errorf("the init answered %s with %v", text, err)
		}
	}
}

func TestLoadTakesSystemCallsByName(t *testing.T) {
	t.Cleanup(func() { loaded = configuration{} })
	for list, reason := range map[string]string{
		`["openat", "ppoll", 1]`: "",
		`["openat", "opennat"]`:  `unknown system call "opennat"`,
		`["SYS_openat"]`:         `unknown system call "SYS_openat"`,
		`["openat", 1.5]`:        "1.5",
	} {
		file := t.TempDir() + "/confined.json"
		if err := os.WriteFile(file, []byte(`{"services": [{"name": "a", "command": ["/bin/true"], "allowed_system_calls": `+list+`}]}`), 0o644); err != nil {
			t.Fatal(err)
		}
		loaded = configuration{}
		err := load(file)
		if reason == "" && err != nil || reason != "" && (err == nil || !strings.Contains(err.Error(), reason)) {
			t.Errorf("the init answered %s with %v", list, err)
		}
		expected := systemCallList{systemCallNumbersByName["openat"], systemCallNumbersByName["ppoll"], 1}
		if reason == "" && err == nil && !slices.Equal(*loaded.Services[0].AllowedSystemCalls, expected) {
			t.Errorf("the init read %s as %v", list, *loaded.Services[0].AllowedSystemCalls)
		}
	}
}
