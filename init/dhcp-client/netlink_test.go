package main

import (
	"net"
	"os"
	"strings"
	"testing"
)

// TestConfigureInterface gives a new network namespace's loopback an address, an MTU, and a route, and reads
// them back from the kernel. It needs CAP_NET_ADMIN in that namespace.
func TestConfigureInterface(t *testing.T) {
	if os.Getenv("NETWORK_NAMESPACE_TEST") == "" {
		t.Skip("NETWORK_NAMESPACE_TEST is unset")
	}
	if err := linkUp("lo"); err != nil {
		t.Fatal(err)
	}
	loopback, err := net.InterfaceByName("lo")
	if err != nil || loopback.Flags&net.FlagUp == 0 {
		t.Fatalf("lo is down: %v", err)
	}
	for range 2 {
		if err := replaceAddress(loopback.Index, net.ParseIP("192.0.2.7"), 24, 600); err != nil {
			t.Fatal(err)
		}
		if err := replaceDefaultRoute(loopback.Index, net.ParseIP("192.0.2.1")); err != nil {
			t.Fatal(err)
		}
	}
	if err := setMaximumTransmissionUnit("lo", 9001); err != nil {
		t.Fatal(err)
	}
	loopback, err = net.InterfaceByName("lo")
	if err != nil || loopback.MTU != 9001 {
		t.Fatalf("lo has MTU %d: %v", loopback.MTU, err)
	}
	addresses, err := loopback.Addrs()
	if err != nil || !strings.Contains(strings.Join(func() (all []string) {
		for _, address := range addresses {
			all = append(all, address.String())
		}
		return all
	}(), " "), "192.0.2.7/24") {
		t.Fatalf("lo holds %v: %v", addresses, err)
	}
	routes, err := os.ReadFile("/proc/net/route")
	if err != nil || !strings.Contains(string(routes), "lo\t00000000\t010200C0\t") {
		t.Fatalf("the routes are %q: %v", routes, err)
	}
}
