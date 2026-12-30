package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func init() {
	// report-network prints the interfaces of its network namespace and what one connection to the address read.
	testCommands["report-network"] = func(arguments []string) {
		interfaces, err := net.Interfaces()
		must(err)
		var names []string
		for _, networkInterface := range interfaces {
			names = append(names, networkInterface.Name)
		}
		var answer []byte
		connection, err := net.DialTimeout("tcp4", arguments[0], 2*time.Second)
		if err == nil {
			connection.SetReadDeadline(time.Now().Add(2 * time.Second))
			answer, err = io.ReadAll(connection)
			connection.Close()
		}
		fmt.Printf("interfaces %v, got %q %v\n", names, answer, err)
	}
}

// The listener's socket lies in the namespace, so only a service of the namespace reaches it.
func TestASocketOfListenThatNamesANetworkNamespaceAnswersThatNamespaceAlone(t *testing.T) {
	directory := performAsPID1(t, os.Args[0], `{"network_namespaces": [{"name": "tunnel"}], "services": [
		{"name": "listener", "command": `+testCommandList("greet")+`, "listen": ["tcp:tunnel:48229"]},
		{"name": "inside", "command": `+testCommandList("report-network", "127.0.0.1:48229")+`, "wait": true, "network_namespace": "tunnel"},
		{"name": "machine", "command": `+testCommandList("report-network", "127.0.0.1:48229")+`, "wait": true},
		{"name": "last", "command": ["/bin/touch", "done"]}]}`)
	logged, err := os.ReadFile(directory + "/logged")
	if err != nil || !strings.Contains(string(logged), `confined: inside: interfaces [lo], got "greeting\n" <nil>`) ||
		!strings.Contains(string(logged), "confined: machine: interfaces ") || !strings.Contains(string(logged), "connect: connection refused\n") {
		t.Errorf("the init logged %s %v", logged, err)
	}
}

// The test's PID 1 holds its capabilities inside its own user namespace alone, so the run mode makes the interface.
func TestANetworkNamespaceHoldsTheInterfacesThatItLists(t *testing.T) {
	output, err := runBuild(t, `{"network_namespaces": [{"name": "tunnel", "interfaces": [{"name": "made0", "type": "dummy"}]}], "services": [
		{"name": "inside", "command": `+testCommandList("report-network", "127.0.0.1:48229")+`, "wait": true, "network_namespace": "tunnel"},
		{"name": "machine", "command": `+testCommandList("report-network", "127.0.0.1:48229")+`, "wait": true}]}`)
	if err != nil || !strings.Contains(output, "confined: inside: interfaces [lo made0], got ") || strings.Count(output, "made0") != 1 || !strings.Contains(output, "confined: machine: interfaces ") {
		t.Errorf("run gave %v and logged %s", err, output)
	}
}
