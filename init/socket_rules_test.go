package main

import (
	"fmt"
	"os"
	"runtime"
	"syscall"
	"testing"
)

func init() {
	if len(os.Args) < 3 || os.Args[1] != "sockets-command" {
		return
	}
	report := func(name string, err error) { fmt.Printf("%s: %v\n", name, err) }
	switch os.Args[2] {
	case "sockets":
		for _, netlink := range []struct {
			name     string
			protocol int
		}{{"route", syscall.NETLINK_ROUTE}, {"netfilter", syscall.NETLINK_NETFILTER}} {
			_, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW, netlink.protocol)
			report(netlink.name, err)
		}
		_, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
		report("stream pair", err)
		_, err = syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
		report("datagram pair", err)
		_, err = syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_RAW, 0)
		report("raw pair", err)
	}
	os.Exit(0)
}

// The filter names every socket, which makes the longest jump that the socket rules take.
func TestSystemCallFilterChecksSocketpairsAndNetlinkProtocols(t *testing.T) {
	const allowed, notPermitted = 0x7fff0000, 0x00050001
	callNumbers := systemCallNumbers[runtime.GOARCH]
	list := []int{int(callNumbers.socket), int(callNumbers.socketpair)}
	var every []string
	for _, kind := range socketKinds {
		every = append(every, kind.name)
	}
	for _, call := range []struct {
		sockets                      []string
		number                       uint32
		family, socketType, protocol uint64
		expected                     uint32
	}{
		{every, callNumbers.socket, syscall.AF_NETLINK, syscall.SOCK_RAW, 22, allowed},
		{every, callNumbers.socket, syscall.AF_PACKET, syscall.SOCK_RAW, 0, notPermitted},
		{every, callNumbers.socketpair, syscall.AF_UNIX, syscall.SOCK_DGRAM, 0, allowed},
		{every, callNumbers.socketpair, syscall.AF_PACKET, syscall.SOCK_RAW, 0, notPermitted},
		{[]string{"netlink:route"}, callNumbers.socket, syscall.AF_NETLINK, syscall.SOCK_RAW, 0, allowed},
		{[]string{"netlink:route"}, callNumbers.socket, syscall.AF_NETLINK, syscall.SOCK_RAW, 12, notPermitted},
		{[]string{"netlink:netfilter", "netlink:route"}, callNumbers.socket, syscall.AF_NETLINK, syscall.SOCK_DGRAM, 12, allowed},
		{[]string{"netlink"}, callNumbers.socket, syscall.AF_NETLINK, syscall.SOCK_RAW, 12, allowed},
		{[]string{}, callNumbers.socketpair, syscall.AF_UNIX, syscall.SOCK_STREAM | syscall.SOCK_CLOEXEC, 0, allowed},
		{[]string{}, callNumbers.socketpair, syscall.AF_UNIX, syscall.SOCK_SEQPACKET, 0, allowed},
		{[]string{}, callNumbers.socketpair, syscall.AF_UNIX, syscall.SOCK_DGRAM, 0, notPermitted},
		{[]string{}, callNumbers.socketpair, syscall.AF_UNIX, syscall.SOCK_RAW, 0, notPermitted},
		{[]string{}, callNumbers.socketpair, 30, syscall.SOCK_STREAM, 0, notPermitted},
		{[]string{"unix"}, callNumbers.socketpair, syscall.AF_UNIX, syscall.SOCK_DGRAM, 0, allowed},
	} {
		for _, calls := range []*[]int{&list, nil} {
			filter := systemCallFilter(calls, &call.sockets, nil, callNumbers, 0, true, false, false)
			if result := filterResult(t, filter, callNumbers.architecture, call.number, call.family, call.socketType, call.protocol); result != call.expected {
				t.Errorf("%v: call %d(%d, %d, %d) gave %#x with the list %v", call.sockets, call.number, call.family, call.socketType, call.protocol, result, calls != nil)
			}
		}
	}
	if result := filterResult(t, systemCallFilter(&[]int{int(callNumbers.socket)}, &every, nil, callNumbers, 0, true, false, false), callNumbers.architecture, callNumbers.socketpair, syscall.AF_UNIX, syscall.SOCK_STREAM, 0); result != notPermitted {
		t.Errorf("an unlisted socketpair gave %#x", result)
	}
}

func TestConfigurationRefusesAnUnknownNetlinkProtocol(t *testing.T) {
	for content, expected := range map[string]string{
		`{"services": [{"name": "a", "command": ["/bin/true"], "allowed_sockets": ["netlink:route"]}]}`: "",
		`{"services": [{"name": "a", "command": ["/bin/true"], "allowed_sockets": ["netlink:none"]}]}`:  `a: unknown socket "netlink:none"`,
	} {
		loaded = configuration{}
		path := t.TempDir() + "/confined.json"
		write(path, content)
		err := load(path)
		if expected == "" && err != nil || expected != "" && (err == nil || err.Error() != expected) {
			t.Errorf("%s gave %v", content, err)
		}
	}
	loaded = configuration{}
}

func TestLaunchedProcessMakesTheListedNetlinkSocketsAndPairsAlone(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("a mount namespace takes user 0")
	}
	expected := "route: <nil>\nnetfilter: operation not permitted\nstream pair: <nil>\ndatagram pair: operation not permitted\nraw pair: operation not permitted\n"
	for _, list := range []string{`"allowed_system_calls": [` + everySystemCall + `], `, ""} {
		if output := launchCommandOfTest(t, `{`+list+`"allowed_sockets": ["netlink:route"]}`, "sockets-command", "sockets"); output != expected {
			t.Errorf("the process printed %q", output)
		}
	}
}
