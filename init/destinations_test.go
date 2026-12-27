package main

import (
	packetfilter "confined/init/packet-filter"
	"net/netip"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
)

func permits(destinations []packetfilter.Destination, protocol uint8, address string, port uint16) bool {
	return slices.ContainsFunc(destinations, func(destination packetfilter.Destination) bool {
		return destination.Protocol == protocol && destination.Port == port && destination.Prefix.Contains(netip.MustParseAddr(address))
	})
}

func TestPublicPermitsPublicAddressesAlone(t *testing.T) {
	destinations, err := expandDestinations([]string{"tcp:public:443"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for address, public := range map[string]bool{
		"1.1.1.1": true, "9.255.255.255": true, "11.0.0.0": true, "100.128.0.1": true, "172.32.0.1": true, "192.1.0.1": true, "223.255.255.255": true, "2600::1": true, "2001:4860:4860::8888": true,
		"0.0.0.0": false, "10.1.2.3": false, "100.64.0.1": false, "127.0.0.1": false, "169.254.169.254": false, "172.31.255.255": false, "192.168.1.1": false, "224.0.0.251": false, "255.255.255.255": false,
		"::": false, "::1": false, "fe80::1": false, "fd00:ec2::254": false, "ff02::1": false, "2001:db8::1": false, "2002:a00:1::": false, "64:ff9b::a00:1": false,
	} {
		if permits(destinations, syscall.IPPROTO_TCP, address, 443) != public {
			t.Errorf("public permits %s: %v", address, !public)
		}
	}
	if permits(destinations, syscall.IPPROTO_UDP, "1.1.1.1", 443) || permits(destinations, syscall.IPPROTO_TCP, "1.1.1.1", 80) {
		t.Error("public permits another protocol or port than the entry's")
	}
}

func TestDestinationEntries(t *testing.T) {
	destinations, err := expandDestinations([]string{"tcp:10.1.2.3/16:80", "udp:[fd00::1]:53", "tcp:loopback:8080", "resolvers"}, []netip.Addr{netip.MustParseAddr("192.168.0.2")})
	if err != nil {
		t.Fatal(err)
	}
	for _, permitted := range []struct {
		protocol uint8
		address  string
		port     uint16
	}{{6, "10.1.255.255", 80}, {17, "fd00::1", 53}, {6, "127.9.9.9", 8080}, {6, "::1", 8080}, {6, "192.168.0.2", 53}, {17, "192.168.0.2", 53}} {
		if !permits(destinations, permitted.protocol, permitted.address, permitted.port) {
			t.Errorf("%v is refused", permitted)
		}
	}
	for _, entry := range []string{"10.0.0.1:80", "tcp:10.0.0.1", "tcp:10.0.0.1:0", "tcp:10.0.0.1:65536", "sctp:10.0.0.1:80", "tcp:example.com:80",
		"tcp:fd00::1:80", "tcp:[10.0.0.1]:80", "tcp:[::ffff:10.0.0.1]:80", "tcp:[fe80::1%eth0]:80", "tcp:[fd00::1:80", "tcp::80"} {
		if _, err := expandDestinations([]string{entry}, nil); err == nil {
			t.Errorf("the entry %q is accepted", entry)
		}
	}
}

func TestInitRefusesDestinationsThatItCannotEnforce(t *testing.T) {
	const enforceable = `"name": "a", "command": ["/bin/true"], "user_number": 2000, "group_number": 2000, "allowed_sockets": ["tcp4"], "destinations": []`
	for entry, accepted := range map[string]bool{
		enforceable: true,
		enforceable + `, "capabilities": ["CAP_NET_BIND_SERVICE"]`:                                             true,
		enforceable + `, "capabilities": ["CAP_NET_ADMIN"]`:                                                    false,
		enforceable + `, "capabilities": ["CAP_SETUID"]`:                                                       false,
		`"name": "a", "command": ["/bin/true"], "allowed_sockets": ["tcp4"], "destinations": []`:               false,
		`"name": "a", "command": ["/bin/true"], "user_number": 2000, "group_number": 2000, "destinations": []`: false,
		strings.Replace(enforceable, `"destinations": []`, `"destinations": ["tcp:anywhere:1"]`, 1):            false,
	} {
		file := t.TempDir() + "/confined.json"
		if err := os.WriteFile(file, []byte(`{"services": [{`+entry+`}]}`), 0o644); err != nil {
			t.Fatal(err)
		}
		loaded = configuration{}
		if err := load(file); (err == nil) != accepted {
			t.Errorf("%s: %v", entry, err)
		}
	}
	loaded = configuration{}
}

func TestInitFailsWhereItCannotAttachTheDestinationPrograms(t *testing.T) {
	previous := cgroupRoot
	defer func() { cgroupRoot = previous }()
	// A directory outside the cgroup tree refuses every program, whatever the test's privileges.
	cgroupRoot = t.TempDir()
	if err := attachDestinationFilter(configuration{Services: []service{{Destinations: &[]string{}}}}); err == nil {
		t.Fatal("the programs attached to a directory")
	}
}
