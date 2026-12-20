package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// Each configuration that the init refuses names a part of the reason.
func TestRefusal(t *testing.T) {
	helper := `"user_id": 2001, "group_id": 2001, "allowed_syscalls": [1]`
	limited := `"address": "192.0.2.1:80", "sources": ["192.0.2.0/24"], "connections_per_minute": 1, "open_connections": 1, "block_seconds": 1, ` + helper
	for text, reason := range map[string]string{
		`{"services": [{"name": "a", "command": ["/bin/true"], "user_id": 1001, "group_id": 1001, "owned_directories": ["/var/lib/a"], "limited_listen": [{` + limited + `}]}], "drop_privileges": {"user_id": 990, "group_id": 990}}`: "",
		`{"steps": [{"mount": {"source": "tmpfs", "target": "/tmp", "type": "tmpfs"}, "run": ["/bin/true"]}]}`:                                                                                                                         "step 0 sets the actions [mount run], and a step sets exactly one",
		`{"steps": [{"reexec": true}, {"seconds": 5}]}`:                                           "step 1 sets the actions [], and a step sets exactly one",
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["tcp:80", "udp:53"]}]}`: "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["80"]}]}`:               `a: the listen entry "80" is other than tcp:<port> or udp:<port>`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["sctp:80"]}]}`:          `a: the listen entry "sctp:80" is other than`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["tcp:192.0.2.1:80"]}]}`: `a: the listen entry "tcp:192.0.2.1:80" is other than`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["udp:0"]}]}`:            `a: the listen entry "udp:0" is other than`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "limited_listen": [{"address": "192.0.2.1:80", "sources": ["192.0.2.0/24"], "connections_per_minute": 1, "open_connections": 1, "block_seconds": 0, "user_id": 2001, "group_id": 2001, "allowed_syscalls": [1]}]}]}`:                                         "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "limited_listen": [{"address": ":80", "sources": ["192.0.2.0/24"], "connections_per_minute": 1, "open_connections": 1, "block_seconds": 0, "user_id": 2001, "group_id": 2001, "allowed_syscalls": [1]}]}]}`:                                                  "a: the limited_listen address \":80\" is other than an IPv4 address",
		`{"services": [{"name": "a", "command": ["/bin/true"], "limited_listen": [{"address": "192.0.2.1:0", "sources": ["192.0.2.0/24"], "connections_per_minute": 1, "open_connections": 1, "block_seconds": 0, "user_id": 2001, "group_id": 2001, "allowed_syscalls": [1]}]}]}`:                                          "a: the limited_listen address \"192.0.2.1:0\" is other than",
		`{"services": [{"name": "a", "command": ["/bin/true"], "limited_listen": [{"address": "[2001:db8::1]:80", "sources": ["192.0.2.0/24"], "connections_per_minute": 1, "open_connections": 1, "block_seconds": 0, "user_id": 2001, "group_id": 2001, "allowed_syscalls": [1]}]}]}`:                                     "a: the limited_listen address \"[2001:db8::1]:80\" is other than",
		`{"services": [{"name": "a", "command": ["/bin/true"], "limited_listen": [{"address": "192.0.2.1:80", "sources": ["192.0.2.0/24"], "connections_per_minute": 1, "open_connections": 1, "block_seconds": 0, "user_id": 2001, "group_id": 2001, "allowed_syscalls": [1], "service_address": "localhost:8080"}]}]}`:    "a: the limited_listen address \"localhost:8080\" is other than",
		`{"services": [{"name": "a", "command": ["/bin/true"], "limited_listen": [{"address": "192.0.2.1:80", "sources": [], "connections_per_minute": 1, "open_connections": 1, "block_seconds": 0, "user_id": 2001, "group_id": 2001, "allowed_syscalls": [1]}]}]}`:                                                       "a: the limited_listen table of 192.0.2.1:80 needs one source or more",
		`{"services": [{"name": "a", "command": ["/bin/true"], "limited_listen": [{"address": "192.0.2.1:80", "connections_per_minute": 1, "open_connections": 1, "block_seconds": 0, "user_id": 2001, "group_id": 2001, "allowed_syscalls": [1]}]}]}`:                                                                      "a: the limited_listen table of 192.0.2.1:80 needs one source or more",
		`{"services": [{"name": "a", "command": ["/bin/true"], "limited_listen": [{"address": "192.0.2.1:80", "sources": ["192.0.2.7"], "connections_per_minute": 1, "open_connections": 1, "block_seconds": 0, "user_id": 2001, "group_id": 2001, "allowed_syscalls": [1]}]}]}`:                                            "a: the limited_listen source \"192.0.2.7\" is other than an address, a slash, and a prefix length",
		`{"services": [{"name": "a", "command": ["/bin/true"], "limited_listen": [{"address": "192.0.2.1:80", "sources": ["192.0.2.0/24"], "connections_per_minute": 0, "open_connections": 1, "block_seconds": 0, "user_id": 2001, "group_id": 2001, "allowed_syscalls": [1]}]}]}`:                                         "a: the limited_listen table of 192.0.2.1:80 needs connections_per_minute and open_connections of 1 or more",
		`{"services": [{"name": "a", "command": ["/bin/true"], "limited_listen": [{"address": "192.0.2.1:80", "sources": ["192.0.2.0/24"], "connections_per_minute": 1, "block_seconds": 0, "user_id": 2001, "group_id": 2001, "allowed_syscalls": [1]}]}]}`:                                                                "a: the limited_listen table of 192.0.2.1:80 needs",
		`{"services": [{"name": "a", "command": ["/bin/true"], "limited_listen": [{"address": "192.0.2.1:80", "sources": ["192.0.2.0/24"], "connections_per_minute": 1, "open_connections": 1, "block_seconds": -1, "user_id": 2001, "group_id": 2001, "allowed_syscalls": [1]}]}]}`:                                        "a: the limited_listen table of 192.0.2.1:80 needs",
		`{"services": [{"name": "a", "command": ["/bin/true"], "private_network": {}, "limited_listen": [{"address": "192.0.2.1:80", "service_address": "127.0.0.1:8080", "sources": ["192.0.2.0/24"], "connections_per_minute": 1, "open_connections": 1, "user_id": 2001, "group_id": 2001, "allowed_syscalls": [1]}]}]}`: "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "limited_listen": [{"address": "192.0.2.1:80", "service_address": "127.0.0.1:8080", "sources": ["192.0.2.0/24"], "connections_per_minute": 1, "open_connections": 1, "user_id": 2001, "group_id": 2001, "allowed_syscalls": [1]}]}]}`:                        "a: the service_address 127.0.0.1:8080 needs a private_network",
		`{"services": [{"name": "a", "command": ["/bin/true"], "private_network": {"proxy_port": 3128, "destinations": ["example.org:443"], "user_id": 2001, "group_id": 2001, "allowed_syscalls": [1]}}]}`:                                                                                                                 "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "private_network": {"proxy_port": 3128, "user_id": 2001, "group_id": 2001, "allowed_syscalls": [1]}}]}`:                                                                                                                                                      "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "private_network": {"destinations": ["example.org:443"]}}]}`:                                                                                                                                                                                                 "a: destinations needs a proxy_port",
		`{"services": [{"name": "a", "command": ["/bin/true"], "private_network": {"proxy_port": 0, "destinations": ["example.org:443"], "user_id": 2001, "group_id": 2001, "allowed_syscalls": [1]}}]}`:                                                                                                                    "a: the proxy_port 0 is outside 1 to 65535",
		`{"services": [{"name": "a", "command": ["/bin/true"], "private_network": {"proxy_port": 65536, "destinations": ["example.org:443"], "user_id": 2001, "group_id": 2001, "allowed_syscalls": [1]}}]}`:                                                                                                                "a: the proxy_port 65536 is outside 1 to 65535",
		`{"services": [{"name": "a", "command": ["/bin/true"], "private_network": {"proxy_port": 3128, "destinations": ["example.org"], "user_id": 2001, "group_id": 2001, "allowed_syscalls": [1]}}]}`:                                                                                                                     "a: the destination \"example.org\" is other than a host, a colon, and a port",
		`{"services": [{"name": "a", "command": ["/bin/true"], "private_network": {"proxy_port": 3128, "destinations": [":443"], "user_id": 2001, "group_id": 2001, "allowed_syscalls": [1]}}]}`:                                                                                                                            "a: the destination \":443\" is other than",
		`{"services": [{"name": "a", "command": ["/bin/true"], "private_network": {"proxy_port": 3128, "destinations": ["example.org:https"], "user_id": 2001, "group_id": 2001, "allowed_syscalls": [1]}}]}`:                                                                                                               "a: the destination \"example.org:https\" is other than",
		`{"services": [{"name": "a", "command": ["/bin/true"], "private_network": {"proxy_port": 3128, "destinations": ["https://example.org:443"], "user_id": 2001, "group_id": 2001, "allowed_syscalls": [1]}}]}`:                                                                                                         "a: the destination \"https://example.org:443\" is other than",
		`{"steps": [{"mount": {"source": "tmpfs", "target": "/tmp", "type": "tmpfs", "flags": ["nosuid", "nodev"]}}]}`:                                                                                                                                                                                                      "",
		`{"steps": [{"reexec": true}, {"mount": {"source": "tmpfs", "target": "/tmp", "type": "tmpfs", "flags": ["nosuid", "noatime"]}}]}`:                                                                                                                                                                                  `step 1: unknown mount flag "noatime"`,
		`{"steps": [{"partition": {"gpt_name": "var", "target": "/var", "type": "ext4", "flags": ["rw"]}}]}`:                                                                                                                                                                                                                `step 0: unknown mount flag "rw"`,
		`{"steps": [{"run": ["/bin/true"], "seconds": 1}], "services": [{"name": "a", "command": ["/bin/true"], "every_seconds": 1}]}`:                                                                                                                                                                                      "",
		`{"steps": [{"run": ["/bin/true"], "seconds": 0}]}`:                                                      "step 0: seconds is 1 or more",
		`{"services": [{"name": "a", "command": ["/bin/true"], "every_seconds": 0}]}`:                            "a: every_seconds is 1 or more",
		`{"services": [{"name": "a", "command": ["/bin/true"], "every_seconds": -5}]}`:                           "a: every_seconds is 1 or more",
		`{"services": [{"name": "a.b_c-1", "command": ["/bin/true"]}, {"name": "a", "command": ["/bin/true"]}]}`: "",
		`{"services": [{"command": ["/bin/true"]}]}`:                                                             `service 0: a name starts with a letter or a digit and goes on with letters, digits, '.', '_', and '-', unlike ""`,
		`{"services": [{"name": "a", "command": ["/bin/true"]}, {"name": "../a", "command": ["/bin/true"]}]}`:    `'-', unlike "../a"`,
		`{"services": [{"name": "a", "command": ["/bin/true"]}, {"name": "a", "command": ["/bin/true"]}]}`:       "service 1: the name a belongs to an earlier service",
		`{"services": [{"name": "a"}]}`:                                                                          "a: a service needs a command",
		`{"services": [{"name": "a", "command": []}]}`:                                                           "a: a service needs a command",
		`{"services": [{"name": "a", "command": ["/bin/true"], "memory_max": "max"}, {"name": "b", "command": ["/bin/true"], "memory_max": "512M"}, {"name": "c", "command": ["/bin/true"], "memory_max": "1048576"}]}`: "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "memory_max": "512MB"}]}`:                                      `a: memory_max holds max or a number of bytes with at most one suffix of K, M, G, T, P, and E, unlike "512MB"`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "memory_max": ""}]}`:                                           `unlike ""`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "memory_max": "1.5G"}]}`:                                       `unlike "1.5G"`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "connect_tcp_ports": [0, 443, 65535], "bind_tcp_ports": []}]}`: "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "connect_tcp_ports": [443, 65536]}]}`:                          "a: the TCP port 65536 is outside 0 to 65535",
		`{"services": [{"name": "a", "command": ["/bin/true"], "private_network": {"bind_tcp_ports": [-1]}}]}`:                "a: private_network: the TCP port -1 is outside 0 to 65535",
		`{"drop_privileges": {"user_id": 990, "group_id": 990, "bind_tcp_ports": [70000]}}`:                                   "drop_privileges: the TCP port 70000 is outside 0 to 65535",
		`{"services": [{"name": "a", "command": ["/bin/true"], "allowed_syscalls": [1]}]}`:                                    "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "allowed_syscalls": []}]}`:                                     "a: allowed_syscalls needs one number or more",
		`{"services": [{"name": "a", "command": ["/bin/true"], "limited_listen": [{"address": "192.0.2.1:80", "sources": ["192.0.2.0/24"], "connections_per_minute": 1, "open_connections": 1, "user_id": 2001, "group_id": 2001, "allowed_syscalls": []}]}]}`: "a: the limited_listen table of 192.0.2.1:80: allowed_syscalls needs one number or more",
		`{"services": [{"name": "a", "command": ["/bin/true"], "private_network": {"proxy_port": 3128, "user_id": 2001, "group_id": 2001, "allowed_syscalls": []}}]}`:                                                                                          "a: private_network: allowed_syscalls needs one number or more",
		`{"drop_privileges": {"user_id": 990, "group_id": 990, "allowed_syscalls": []}}`:                                                                 "drop_privileges: allowed_syscalls needs one number or more",
		`{"services": [{"name": "a", "command": ["/bin/true"], "allowed_syscalls": [0, 1, 2147483647]}]}`:                                                "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "allowed_syscalls": [1, -1]}]}`:                                                           "a: the system call number -1 is outside 0 to 2147483647",
		`{"drop_privileges": {"user_id": 990, "group_id": 990, "allowed_syscalls": [4294967297]}}`:                                                       "drop_privileges: the system call number 4294967297 is outside 0 to 2147483647",
		`{"drop_privileges": {"user_id": 0, "group_id": 990}}`:                                                                                           "drop_privileges needs",
		`{"services": [{"name": "a", "command": ["/bin/true"], "every_seconds": 5}], "drop_privileges": {"user_id": 990, "group_id": 990}}`:              "a: every_seconds needs",
		`{"services": [{"name": "a", "command": ["/bin/true"], "user_id": 1001}]}`:                                                                       "a: a service names a user_id and a group_id",
		`{"services": [{"name": "a", "command": ["/bin/true"], "owned_directories": ["/var/lib/a"]}]}`:                                                   "a: owned_directories needs",
		`{"services": [{"name": "a", "command": ["/bin/true"], "user_id": 990, "group_id": 990}], "drop_privileges": {"user_id": 990, "group_id": 990}}`: "a: user_id 990 belongs to the reaper",
		`{"services": [{"name": "a", "command": ["/bin/true"], "limited_listen": [{"address": "192.0.2.1:80", "sources": ["192.0.2.0/24"], "connections_per_minute": 1, "open_connections": 1, "block_seconds": 0, "allowed_syscalls": [1]}]}]}`: "a: each limited_listen and each private_network with a proxy_port names a user_id",
		`{"services": [{"name": "a", "command": ["/bin/true"], "private_network": {"proxy_port": 3128, "destinations": ["example.org:443"], "user_id": 2001, "group_id": 2001}}]}`:                                                               "names the allowed_syscalls",
		`{"services": [{"name": "a", "command": ["/bin/true"], "user_id": 2001, "group_id": 2001, "limited_listen": [{` + limited + `}]}]}`:                                                                                                      "a: the user_id 2001 of a helper belongs to the service a",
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
