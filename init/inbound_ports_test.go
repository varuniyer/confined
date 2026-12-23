package main

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestInboundPortsAreThoseThatTheServicesOfTheMachinesNetworkTakeTrafficOn(t *testing.T) {
	var decoded configuration
	err := json.Unmarshal([]byte(`{"services": [
		{"listen": ["tcp:443", "udp:53", "unix:/run/socket"], "bind_tcp_ports": [25, 443], "bind_udp_ports": [0, 41641]},
		{"limited_listen": [{"address": "192.0.2.1:993"}]},
		{"private_network_namespace": {}, "bind_tcp_ports": [8080], "listen": ["tcp:80"]}]}`), &decoded)
	if err != nil {
		t.Fatal(err)
	}
	tcp, udp := decoded.inboundPorts()
	if !slices.Equal(tcp, []int{25, 80, 443, 993}) || !slices.Equal(udp, []int{53, 41641}) {
		t.Errorf("the TCP ports are %v and the UDP ports %v", tcp, udp)
	}
}
