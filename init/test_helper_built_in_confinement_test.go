package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

func reportAttempt(name string, err error) {
	if err != nil {
		fmt.Println(name+":", err)
		return
	}
	fmt.Println(name + ": allowed")
}

func attemptSocket(name string, family, socketType int) {
	socket, err := syscall.Socket(family, socketType, 0)
	if err == nil {
		syscall.Close(socket)
	}
	reportAttempt(name, err)
}

func attemptDial(network, address string) {
	connection, err := net.DialTimeout(network, address, time.Second)
	if err == nil {
		connection.Close()
	}
	reportAttempt("connect "+address, err)
}

func init() {
	testCommands["probe-helper"] = func(arguments []string) {
		_, err := os.ReadFile("/etc/hosts")
		reportAttempt("read /etc", err)
		_, err = os.ReadFile("/usr/bin/true")
		reportAttempt("read /usr", err)
		reportAttempt("write /etc", os.WriteFile("/etc/probe", nil, 0o644))
		attemptSocket("unix socket", syscall.AF_UNIX, syscall.SOCK_STREAM)
		attemptSocket("tcp socket", syscall.AF_INET, syscall.SOCK_STREAM)
		attemptSocket("udp socket", syscall.AF_INET, syscall.SOCK_DGRAM)
		for _, port := range []int{53, 54} {
			connection, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
			if err == nil {
				connection.Close()
			}
			reportAttempt("udp "+strconv.Itoa(port), err)
		}
		_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, 1, 0x5401, uintptr(unsafe.Pointer(&[64]byte{})))
		reportAttempt("ioctl", errno)
		for _, argument := range arguments {
			if filepath.IsAbs(argument) {
				attemptDial("unix", argument)
			} else {
				attemptDial("tcp4", argument)
			}
		}
	}
	// greet answers each connection on the listener of descriptor 3, or on the address of its argument.
	testCommands["greet"] = func(arguments []string) {
		var listener net.Listener
		var err error
		if len(arguments) > 0 {
			listener, err = net.Listen("tcp4", arguments[0])
		} else {
			listener, err = net.FileListener(os.NewFile(3, "listener"))
		}
		must(err)
		for {
			connection, err := listener.Accept()
			must(err)
			io.WriteString(connection, "greeting\n")
			connection.Close()
		}
	}
	testCommands["print-greeting"] = func(arguments []string) {
		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
			connection, err := net.Dial("tcp4", arguments[0])
			var answer []byte
			if err == nil {
				if len(arguments) > 1 {
					fmt.Fprintf(connection, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", arguments[1], arguments[1])
				}
				connection.SetReadDeadline(time.Now().Add(2 * time.Second))
				for !strings.Contains(string(answer), "greeting\n") {
					buffer := make([]byte, 256)
					count, errRead := connection.Read(buffer)
					answer, err = append(answer, buffer[:count]...), errRead
					if err != nil {
						break
					}
				}
				connection.Close()
			}
			if strings.Contains(string(answer), "greeting\n") || time.Now().After(deadline) {
				fmt.Printf("got %q %v\n", answer, err)
				return
			}
		}
	}
}

// listenOn accepts and closes each connection to the address until the test ends.
func listenOn(t *testing.T, network, address string) {
	listener, err := net.Listen(network, address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	if network == "unix" {
		if err := os.Chmod(address, 0o666); err != nil {
			t.Fatal(err)
		}
	}
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			connection.Close()
		}
	}()
}

func TestAHelpersBuiltInConfinementPermitsItsWorkAlone(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("a new mount namespace takes user 0")
	}
	// A socket's path holds at most 107 bytes, so each socket takes a short temporary directory.
	directories := [2]string{}
	for index := range directories {
		directory, err := os.MkdirTemp("", "")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(directory) })
		if err := os.Chmod(directory, 0o755); err != nil {
			t.Fatal(err)
		}
		directories[index] = directory + "/socket"
		listenOn(t, "unix", directories[index])
	}
	listenOn(t, "tcp4", "127.0.0.1:443")
	listenOn(t, "tcp4", "127.0.0.1:48225")
	refused := func(network, address, call string) string {
		return "connect " + address + ": dial " + network + " " + address + ": " + call + "\n"
	}
	for name, probe := range map[string]struct {
		lists confinement
		want  string
	}{
		"a limiter to a Unix socket": {limiterConfinement(nil, directories[0]), "read /etc: open /etc/hosts: no such file or directory\nread /usr: open /usr/bin/true: no such file or directory\nwrite /etc: open /etc/probe: no such file or directory\n" +
			"unix socket: allowed\ntcp socket: operation not permitted\nudp socket: operation not permitted\nudp 53: dial udp4 127.0.0.1:53: socket: operation not permitted\nudp 54: dial udp4 127.0.0.1:54: socket: operation not permitted\nioctl: operation not permitted\n" +
			"connect " + directories[0] + ": allowed\n" + "connect " + directories[1] + ": dial unix " + directories[1] + ": connect: no such file or directory\n" +
			refused("tcp4", "127.0.0.1:443", "socket: operation not permitted") + refused("tcp4", "127.0.0.1:48225", "socket: operation not permitted")},
		"a limiter to an address": {limiterConfinement(nil, "127.0.0.1:48225"), "read /etc: open /etc/hosts: no such file or directory\nread /usr: open /usr/bin/true: no such file or directory\nwrite /etc: open /etc/probe: no such file or directory\n" +
			"unix socket: operation not permitted\ntcp socket: allowed\nudp socket: operation not permitted\nudp 53: dial udp4 127.0.0.1:53: socket: operation not permitted\nudp 54: dial udp4 127.0.0.1:54: socket: operation not permitted\nioctl: operation not permitted\n" +
			refused("unix", directories[0], "socket: operation not permitted") + refused("unix", directories[1], "socket: operation not permitted") +
			refused("tcp4", "127.0.0.1:443", "connect: permission denied") + "connect 127.0.0.1:48225: allowed\n"},
		"a proxy": {proxyConfinement(nil, []string{"example.org:443"}), "read /etc: allowed\nread /usr: open /usr/bin/true: no such file or directory\nwrite /etc: open /etc/probe: read-only file system\n" +
			"unix socket: operation not permitted\ntcp socket: allowed\nudp socket: allowed\nudp 53: allowed\nudp 54: dial udp4 127.0.0.1:54: connect: permission denied\nioctl: operation not permitted\n" +
			refused("unix", directories[0], "socket: operation not permitted") + refused("unix", directories[1], "socket: operation not permitted") +
			"connect 127.0.0.1:443: allowed\n" + refused("tcp4", "127.0.0.1:48225", "connect: permission denied")},
	} {
		number := 2001
		settings, err := json.Marshal(launchSettings{userAndGroup: userAndGroup{&number, &number}, confinement: probe.lists})
		if err != nil {
			t.Fatal(err)
		}
		output, err := launchedOutput(t, string(settings), "test-command", "probe-helper", directories[0], directories[1], "127.0.0.1:443", "127.0.0.1:48225")
		if err != nil || output != probe.want {
			t.Errorf("%s printed %v\n%s", name, err, output)
		}
	}
}

func TestInitsHelpersCarryConnectionsUnderTheirBuiltInConfinement(t *testing.T) {
	own, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, helper := range []string{"connection-limiter", "outbound-proxy"} {
		if _, err := os.Stat(filepath.Dir(own) + "/" + helper); err != nil {
			t.Skip("the helpers lie beside the test binary only after go build -o")
		}
	}
	if os.Getuid() == 0 {
		addAddress(t, net.IPv4(1, 2, 3, 4))
		listener, err := net.Listen("tcp4", "1.2.3.4:48226")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { listener.Close() })
		go func() {
			for {
				connection, err := listener.Accept()
				if err != nil {
					return
				}
				io.WriteString(connection, "greeting\n")
				connection.Close()
			}
		}()
	}
	helper := func(user int) string {
		return fmt.Sprintf(`"user_number": %d, "group_number": %d, "allowed_system_calls": [%s]`, user, user, everySystemCall)
	}
	limiter := `"sources": ["127.0.0.0/8"], "connections_per_minute": 1000, "open_connections": 10, ` + helper(2001)
	directory := performAsPID1(t, os.Args[0], `{"steps": [{"run_command": `+testCommandList("write", "/etc/hosts", "1.2.3.4 destination.test\n")+`}], "services": [
		{"name": "unix", "command": `+testCommandList("greet")+`, "limited_listen": [{"address": "127.0.0.1:48227", `+limiter+`}]},
		{"name": "address", "command": `+testCommandList("greet", "127.0.0.1:8080")+`, "private_network_namespace": {},
			"limited_listen": [{"address": "127.0.0.1:48228", "service_address": "127.0.0.1:8080", `+strings.ReplaceAll(limiter, "2001", "2002")+`}]},
		{"name": "through-unix", "command": `+testCommandList("print-greeting", "127.0.0.1:48227")+`, "wait": true},
		{"name": "through-address", "command": `+testCommandList("print-greeting", "127.0.0.1:48228")+`, "wait": true},
		{"name": "through-proxy", "command": `+testCommandList("print-greeting", "127.0.0.1:3128", "destination.test:48226")+`, "wait": true,
			"private_network_namespace": {"proxy_port": 3128, "destinations": ["destination.test:48226"], `+helper(2003)+`}},
		{"name": "last", "command": ["/bin/touch", "done"]}]}`)
	logged, err := os.ReadFile(directory + "/logged")
	for _, line := range []string{`through-unix: got "greeting\n"`, `through-address: got "greeting\n"`, `through-proxy: got "HTTP/1.1 200 Connection established\r\n\r\ngreeting\n"`} {
		if err != nil || !strings.Contains(string(logged), line) {
			t.Errorf("the log lacks %s: %v\n%s", line, err, logged)
		}
	}
}
