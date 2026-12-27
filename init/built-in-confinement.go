package main

import (
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
)

// helperSettings is what a table states for its helper.
type helperSettings struct {
	userAndGroup
	AllowedSystemCalls *systemCallList `json:"allowed_system_calls"`
}

func (table helperSettings) statedSettings() launchSettings {
	return launchSettings{userAndGroup: table.userAndGroup, confinement: confinement{AllowedSystemCalls: table.AllowedSystemCalls}}
}

func emptyLists(systemCalls *systemCallList) confinement {
	return confinement{AllowedSystemCalls: systemCalls, ConnectTCPPorts: &[]int{}, BindTCPPorts: &[]int{}, ConnectUDPPorts: &[]int{},
		BindUDPPorts: &[]int{}, AllowedSockets: &[]string{}, AllowedIoctls: &[]uint32{}, ConnectUnixPaths: &[]string{}}
}

// limiterConfinement reads the argument that the limiter's command takes, a Unix socket's path or an IPv4 address
// and port, so the lists permit exactly the target that the limiter connects to.
func limiterConfinement(systemCalls *systemCallList, serviceTarget string) confinement {
	lists := emptyLists(systemCalls)
	lists.ReadPaths, lists.WritePaths, lists.ExecutePaths = &[]string{}, &[]string{}, &[]string{}
	if address, err := netip.ParseAddrPort(serviceTarget); err == nil {
		lists.AllowedSockets, lists.ConnectTCPPorts = &[]string{"tcp4"}, &[]int{int(address.Port())}
	} else {
		lists.AllowedSockets, lists.ConnectUnixPaths = &[]string{"unix"}, &[]string{filepath.Dir(serviceTarget)}
	}
	return lists
}

// Port 0 of BindUDPPorts lets the proxy connect a UDP socket.
func proxyConfinement(systemCalls *systemCallList, destinations []string) confinement {
	lists := emptyLists(systemCalls)
	lists.ReadPaths, lists.WritePaths, lists.ExecutePaths = &[]string{"/etc"}, &[]string{}, &[]string{}
	ports := []int{53}
	for _, destination := range destinations {
		// Each destination is a host and a port, as refusal requires.
		_, port, _ := net.SplitHostPort(destination)
		number, _ := strconv.Atoi(port)
		ports = append(ports, number)
	}
	slices.Sort(ports)
	ports = slices.Compact(ports)
	lists.AllowedSockets, lists.ConnectTCPPorts = &[]string{"tcp4", "udp4"}, &ports
	lists.ConnectUDPPorts, lists.BindUDPPorts = &[]int{53}, &[]int{0}
	return lists
}
