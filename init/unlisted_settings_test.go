package main

import (
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"
)

func init() {
	testCommands["probe-access"] = func(arguments []string) {
		_, errRead := os.ReadFile(arguments[0])
		socket, errSocket := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
		if errSocket == nil {
			syscall.Close(socket)
		}
		_, errMap := syscall.Mmap(-1, 0, os.Getpagesize(), syscall.PROT_READ|syscall.PROT_EXEC, syscall.MAP_PRIVATE|syscall.MAP_ANON)
		fmt.Println("read", errRead == nil, "socket", errSocket == nil, "map", errMap == nil)
	}
}

// loadDenied loads the configuration as the init outside a test does.
func loadDenied(t *testing.T, content string) error {
	path := t.TempDir() + "/confined.json"
	write(path, content)
	skipDenyByDefault, loaded = false, configuration{}
	t.Cleanup(func() { skipDenyByDefault, loaded = true, configuration{} })
	return load(path)
}

func TestAServiceIsDeniedWhatItLeavesOut(t *testing.T) {
	if err := loadDenied(t, `{"services": [{"name": "a", "command": ["/bin/true"], "memory_max": "max"}]}`); err == nil || !strings.Contains(err.Error(), "allowed_system_calls") {
		t.Errorf("a service without settings gave %v", err)
	}
	if err := loadDenied(t, `{"services": [{"name": "a", "command": ["/bin/true"], "memory_max": "max", "allowed_system_calls": "any"}]}`); err != nil {
		t.Fatal(err)
	}
	denied := loaded.Services[0]
	for name, permitsNone := range map[string]bool{
		"read_paths": denied.ReadPaths != nil && len(*denied.ReadPaths) == 0, "write_paths": denied.WritePaths != nil && len(*denied.WritePaths) == 0,
		"execute_paths": denied.ExecutePaths != nil && len(*denied.ExecutePaths) == 0, "connect_unix_paths": denied.ConnectUnixPaths != nil && len(*denied.ConnectUnixPaths) == 0,
		"connect_tcp_ports": denied.ConnectTCPPorts != nil && len(*denied.ConnectTCPPorts) == 0, "bind_tcp_ports": denied.BindTCPPorts != nil && len(*denied.BindTCPPorts) == 0,
		"connect_udp_ports": denied.ConnectUDPPorts != nil && len(*denied.ConnectUDPPorts) == 0, "bind_udp_ports": denied.BindUDPPorts != nil && len(*denied.BindUDPPorts) == 0,
		"allowed_sockets": denied.AllowedSockets != nil && len(*denied.AllowedSockets) == 0, "allowed_ioctls": denied.AllowedIoctls != nil && len(*denied.AllowedIoctls) == 0,
	} {
		if !permitsNone {
			t.Errorf("an absent %s permits something", name)
		}
	}
	if denied.AllowedSystemCalls != nil || denied.Destinations != nil {
		t.Errorf("\"any\" left a system call list, or a service without sockets got destinations")
	}
}

func TestAServiceStatesItsMemoryMax(t *testing.T) {
	for _, settings := range []string{`"allowed_system_calls": "any"`, `"outside_domains": true`} {
		if err := loadDenied(t, `{"services": [{"name": "a", "command": ["/bin/true"], `+settings+`}]}`); err == nil || !strings.Contains(err.Error(), "a: a service states its memory_max") {
			t.Errorf("a service with %s and without memory_max gave %v", settings, err)
		}
		for _, limit := range []string{"max", "64M"} {
			if err := loadDenied(t, `{"services": [{"name": "a", "command": ["/bin/true"], "memory_max": "`+limit+`", `+settings+`}]}`); err != nil {
				t.Errorf("a service with %s and the memory_max %s gave %v", settings, limit, err)
			}
		}
	}
}

func TestAnyLiftsASetting(t *testing.T) {
	settings := ""
	for _, name := range limitableSettings {
		settings += fmt.Sprintf(`, %q: "any"`, name)
	}
	if err := loadDenied(t, `{"services": [{"name": "a", "command": ["/bin/true"], "memory_max": "max"`+settings+`}]}`); err != nil {
		t.Fatal(err)
	}
	lifted := loaded.Services[0]
	if lifted.AllowedSystemCalls != nil || lifted.ConnectTCPPorts != nil || lifted.BindTCPPorts != nil || lifted.ConnectUDPPorts != nil ||
		lifted.BindUDPPorts != nil || lifted.AllowedSockets != nil || lifted.AllowedIoctls != nil || lifted.Destinations != nil {
		t.Errorf("\"any\" left a limit: %+v", lifted)
	}
	for _, content := range []string{
		`{"services": [{"name": "a", "command": ["/bin/true"], "memory_max": "max", "allowed_system_calls": "any", "read_paths": "any"}]}`,
		`{"steps": [{"run_command": ["/bin/true"], "capabilities": "any"}]}`,
	} {
		if err := loadDenied(t, content); err == nil {
			t.Errorf("%s passed", content)
		}
	}
}

func TestDestinationsAreDeniedWhereASocketCouldReachOne(t *testing.T) {
	const user = `"user_number": 2000, "group_number": 2000, `
	for settings, want := range map[string]string{
		user + `"allowed_sockets": ["unix"]`:                                  "absent",
		user + `"allowed_sockets": ["tcp4"]`:                                  "[]",
		user + `"listen": ["udp:53"]`:                                         "[]",
		user + `"allowed_sockets": ["tcp4"], "private_network_namespace": {}`: "absent",
		user + `"listen": ["packet:ipv4:udp:68"], "allowed_sockets": []`:      "absent",
		user + `"listen": ["udp:53"], "private_network_namespace": {"proxy_port": 3128, "user_number": 2001, "group_number": 2001, "allowed_system_calls": [0]}`: "[tcp:loopback:3128]",
	} {
		if err := loadDenied(t, `{"services": [{"name": "a", "command": ["/bin/true"], "memory_max": "max", "allowed_system_calls": "any", `+settings+`}]}`); err != nil {
			t.Errorf("%s: %v", settings, err)
			continue
		}
		got := "absent"
		if destinations := loaded.Services[0].Destinations; destinations != nil {
			got = fmt.Sprint(*destinations)
		}
		if got != want {
			t.Errorf("%s: want destinations %s, got %s", settings, want, got)
		}
	}
	for settings, reason := range map[string]string{`"allowed_sockets": ["tcp4"]`: "destinations needs a user_number", user + `"allowed_sockets": "any"`: "destinations needs allowed_sockets",
		user + `"allowed_sockets": ["tcp4"], "listen": ["packet:ipv4:udp:68"]`: "destinations stands beside no packet entry of listen"} {
		if err := loadDenied(t, `{"services": [{"name": "a", "command": ["/bin/true"], "memory_max": "max", "allowed_system_calls": "any", `+settings+`}]}`); err == nil || !strings.Contains(err.Error(), reason) {
			t.Errorf("%s: want %q, got %v", settings, reason, err)
		}
	}
}

func TestRunDeniesAServiceWhatItLeavesOut(t *testing.T) {
	t.Setenv("DENY_BY_DEFAULT", "1")
	command := testCommandList("probe-access", "/etc/hosts")
	output, err := runBuild(t, `{"services": [{"name": "denied", "command": `+command+`, "wait": true, "memory_max": "max", "allowed_system_calls": "any"},
		{"name": "granted", "command": `+command+`, "wait": true, "memory_max": "64M", "allowed_system_calls": "any", "read_paths": ["/etc"], "allowed_sockets": ["unix"],
		 "disabled_defaults": ["executable_mapping_block"]}]}`)
	if err != nil || !strings.Contains(output, "denied: read false socket false map false\n") || !strings.Contains(output, "granted: read true socket true map true\n") {
		t.Errorf("run gave %v and logged %q", err, output)
	}
}
