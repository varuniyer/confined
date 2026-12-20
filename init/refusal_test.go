package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// Each configuration that the init refuses names a part of the reason.
func TestRefusal(t *testing.T) {
	helper := `"user_id": 2001, "group_id": 2001, "allowed_syscalls": []`
	limited := `"address": "192.0.2.1:80", "sources": ["192.0.2.0/24"], "connections_per_minute": 1, "open_connections": 1, "block_seconds": 1, ` + helper
	for text, reason := range map[string]string{
		`{"services": [{"name": "a", "command": ["/bin/true"], "user_id": 1001, "group_id": 1001, "owned_directories": ["/var/lib/a"], "limited_listen": [{` + limited + `}]}], "drop_privileges": {"user_id": 990, "group_id": 990}}`: "",
		`{"steps": [{"mount": {"source": "tmpfs", "target": "/tmp", "type": "tmpfs"}, "run": ["/bin/true"]}]}`:                                                                                                                         "step 0 sets the actions [mount run], and a step sets exactly one",
		`{"steps": [{"reexec": true}, {"seconds": 5}]}`:                                                                                                  "step 1 sets the actions [], and a step sets exactly one",
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["tcp:80", "udp:53"]}]}`:                                                        "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["80"]}]}`:                                                                      `a: the listen entry "80" is other than tcp:<port> or udp:<port>`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["sctp:80"]}]}`:                                                                 `a: the listen entry "sctp:80" is other than`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["tcp:192.0.2.1:80"]}]}`:                                                        `a: the listen entry "tcp:192.0.2.1:80" is other than`,
		`{"services": [{"name": "a", "command": ["/bin/true"], "listen": ["udp:0"]}]}`:                                                                   `a: the listen entry "udp:0" is other than`,
		`{"drop_privileges": {"user_id": 0, "group_id": 990}}`:                                                                                           "drop_privileges needs",
		`{"services": [{"name": "a", "command": ["/bin/true"], "every_seconds": 5}], "drop_privileges": {"user_id": 990, "group_id": 990}}`:              "a: every_seconds needs",
		`{"services": [{"name": "a", "command": ["/bin/true"], "user_id": 1001}]}`:                                                                       "a: a service names a user_id and a group_id",
		`{"services": [{"name": "a", "command": ["/bin/true"], "owned_directories": ["/var/lib/a"]}]}`:                                                   "a: owned_directories needs",
		`{"services": [{"name": "a", "command": ["/bin/true"], "user_id": 990, "group_id": 990}], "drop_privileges": {"user_id": 990, "group_id": 990}}`: "a: user_id 990 belongs to the reaper",
		`{"services": [{"name": "a", "command": ["/bin/true"], "limited_listen": [{"address": "192.0.2.1:80", "sources": ["192.0.2.0/24"], "connections_per_minute": 1, "open_connections": 1, "allowed_syscalls": []}]}]}`: "a: each limited_listen and each private_network with a proxy_port names a user_id",
		`{"services": [{"name": "a", "command": ["/bin/true"], "private_network": {"proxy_port": 3128, "destinations": ["example.org:443"], "user_id": 2001, "group_id": 2001}}]}`:                                          "names the allowed_syscalls",
		`{"services": [{"name": "a", "command": ["/bin/true"], "user_id": 2001, "group_id": 2001, "limited_listen": [{` + limited + `}]}]}`:                                                                                 "a: the user_id 2001 of a helper belongs to the service a",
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
