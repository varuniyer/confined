package main

import (
	"confined/init/loopback"
	packetfilter "confined/init/packet-filter"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func permits(destinations []packetfilter.Destination, protocol uint8, address string, port uint16) bool {
	return slices.ContainsFunc(destinations, func(destination packetfilter.Destination) bool {
		return destination.Protocol == protocol && (destination.AnyPort || destination.Port == port) && destination.Prefix.Contains(netip.MustParseAddr(address))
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
	destinations, err := expandDestinations([]string{"tcp:10.1.2.3/16:80", "udp:[fd00::1]:53", "tcp:loopback:8080", "resolvers", "udp:192.0.2.1:*"}, []netip.Addr{netip.MustParseAddr("192.168.0.2")})
	if err != nil {
		t.Fatal(err)
	}
	for _, permitted := range []struct {
		protocol uint8
		address  string
		port     uint16
	}{{6, "10.1.255.255", 80}, {17, "fd00::1", 53}, {6, "127.9.9.9", 8080}, {6, "::1", 8080}, {6, "192.168.0.2", 53}, {17, "192.168.0.2", 53}, {17, "192.0.2.1", 9999}} {
		if !permits(destinations, permitted.protocol, permitted.address, permitted.port) {
			t.Errorf("%v is refused", permitted)
		}
	}
	for _, entry := range []string{"10.0.0.1:80", "tcp:10.0.0.1", "tcp:10.0.0.1:0", "tcp:10.0.0.1:65536", "sctp:10.0.0.1:80", "tcp:example.com:80",
		"tcp:10.0.0.1:**", "tcp:fd00::1:80", "tcp:[10.0.0.1]:80", "tcp:[::ffff:10.0.0.1]:80", "tcp:[fe80::1%eth0]:80", "tcp:[fd00::1:80", "tcp::80"} {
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

// reach attempts each operation=address:port and prints whether the kernel permitted it.
func reach(attempts []string) {
	for _, attempt := range attempts {
		operation, target, _ := strings.Cut(attempt, "=")
		address := netip.MustParseAddrPort(target)
		family, sockaddr := syscall.AF_INET6, syscall.Sockaddr(&syscall.SockaddrInet6{Port: int(address.Port()), Addr: address.Addr().As16()})
		if address.Addr().Is4() {
			family, sockaddr = syscall.AF_INET, &syscall.SockaddrInet4{Port: int(address.Port()), Addr: address.Addr().As4()}
		}
		socketType := syscall.SOCK_DGRAM
		if operation == "tcp" || operation == "fastopen" {
			socketType = syscall.SOCK_STREAM
		}
		socket, err := syscall.Socket(family, socketType, 0)
		if operation == "inherited" {
			socket, err = 3, nil
		}
		if err == nil {
			switch operation {
			case "tcp", "udp":
				err = syscall.Connect(socket, sockaddr)
			case "sendto", "inherited":
				err = syscall.Sendto(socket, []byte("x"), 0, sockaddr)
			case "sendto-connected":
				// The socket is connected to a permitted port, and the datagram names another destination.
				if err = syscall.Connect(socket, &syscall.SockaddrInet4{Port: 8001, Addr: [4]byte{127, 0, 0, 2}}); err == nil {
					err = syscall.Sendto(socket, []byte("x"), 0, sockaddr)
				}
			case "fastopen":
				// The flag is MSG_FASTOPEN.
				err = syscall.Sendto(socket, []byte("x"), 0x20000000, sockaddr)
			case "source-route":
				// A loose source route with one hop: the packet goes to 127.0.0.3 and names the checked address.
				if err = syscall.SetsockoptString(socket, syscall.IPPROTO_IP, syscall.IP_OPTIONS, "\x83\x07\x04\x7f\x00\x00\x03\x00"); err == nil {
					err = syscall.Sendto(socket, []byte("x"), 0, sockaddr)
				}
			case "record-route":
				// An option that keeps the destination, which the programs refuse with every other one.
				if err = syscall.SetsockoptString(socket, syscall.IPPROTO_IP, syscall.IP_OPTIONS, "\x07\x07\x04\x00\x00\x00\x00"); err == nil {
					err = syscall.Sendto(socket, []byte("x"), 0, sockaddr)
				}
			case "routing-header":
				// The segment routing header holds one segment, ::1.
				// The option 57 is IPV6_RTHDR.
				if err = syscall.SetsockoptString(socket, syscall.IPPROTO_IPV6, 57, string(append([]byte{0, 2, 4, 0, 0, 0, 0, 0}, netip.IPv6Loopback().AsSlice()...))); err == nil {
					err = syscall.Sendto(socket, []byte("x"), 0, sockaddr)
				}
			}
		}
		verdict := "permitted"
		if errors.Is(err, syscall.EPERM) {
			verdict = "refused"
		} else if err != nil {
			verdict = "failed with " + err.Error()
		}
		fmt.Println(attempt, verdict)
	}
}

// attempted returns the operation=address:port that each verdict judges.
func attempted(verdicts []string) (attempts []string) {
	for _, verdict := range verdicts {
		attempt, _, _ := strings.Cut(verdict, " ")
		attempts = append(attempts, attempt)
	}
	return attempts
}

// inNewNetworkNamespace runs the test again in a network namespace of its own with loopback up, and reports
// whether the caller is that run. It takes a kernel that lets it load programs.
func inNewNetworkNamespace(t *testing.T) bool {
	if os.Getenv("DESTINATIONS_TEST") == "" {
		if os.Getuid() != 0 {
			t.Skip("a new network namespace takes user 0")
		}
		command := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
		command.Env = append(os.Environ(), "DESTINATIONS_TEST=1")
		command.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, output)
		}
		t.Logf("%s", output)
		if strings.Contains(string(output), "--- SKIP") {
			t.Skip("loading a program takes CAP_BPF in the first user namespace")
		}
		return false
	}
	socket, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err == nil {
		err = loopback.BringUp(socket)
		syscall.Close(socket)
	}
	if err != nil {
		t.Fatal(err)
	}
	// The probe attaches to an empty cgroup, so it adds nothing to the programs under test.
	_, err = packetfilter.AttachDestinations(testCgroup(t, "probe"))
	if errors.Is(err, syscall.EPERM) {
		t.Skip("loading a program takes CAP_BPF in the first user namespace")
	}
	if err != nil {
		t.Fatal(err)
	}
	return true
}

// listenOnEach keeps a TCP listener and a UDP socket on each address, so a permitted attempt succeeds.
func listenOnEach(t *testing.T, addresses ...string) {
	for _, address := range addresses {
		listener, err := net.Listen("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { listener.Close() })
		datagrams, err := net.ListenPacket("udp", address)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { datagrams.Close() })
	}
}

// reachableCommand returns a copy of the test binary in a directory that any user can search.
func reachableCommand(t *testing.T) string {
	directory, err := os.MkdirTemp("", "destinations")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(directory) })
	content, err := os.ReadFile(os.Args[0])
	if err == nil {
		err = errors.Join(os.Chmod(directory, 0o755), os.WriteFile(directory+"/reach", content, 0o755), os.Chmod(directory+"/reach", 0o755))
	}
	if err != nil {
		t.Fatal(err)
	}
	return directory + "/reach"
}

func testCgroup(t *testing.T, name string) string {
	cgroup := "/sys/fs/cgroup/destinations-test-" + name + "-" + strconv.Itoa(os.Getpid())
	if err := os.Mkdir(cgroup, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		entries, _ := os.ReadDir(cgroup)
		for _, entry := range entries {
			if entry.IsDir() {
				os.Remove(cgroup + "/" + entry.Name())
			}
		}
		removeCgroup(cgroup)
	})
	return cgroup
}

func TestServicesReachTheStatedDestinationsAlone(t *testing.T) {
	if !inNewNetworkNamespace(t) {
		return
	}
	listenOnEach(t, "127.0.0.2:8001", "127.0.0.3:8001", "127.0.0.2:8002", "[::1]:8001", "[::1]:8002")
	command := reachableCommand(t)
	services := []struct {
		name         string
		destinations *[]string
		verdicts     []string
	}{
		{"listed", &[]string{"tcp:127.0.0.2:8001", "udp:127.0.0.2:8001", "tcp:[::1]:8001", "udp:[::1]:8001"}, []string{
			"tcp=127.0.0.2:8001 permitted", "udp=127.0.0.2:8001 permitted", "sendto=127.0.0.2:8001 permitted", "fastopen=127.0.0.2:8001 permitted",
			"tcp=[::ffff:127.0.0.2]:8001 permitted", "sendto=[::ffff:127.0.0.2]:8001 permitted", "tcp=[::1]:8001 permitted", "sendto=[::1]:8001 permitted",
			"tcp=127.0.0.3:8001 refused", "tcp=127.0.0.2:8002 refused", "udp=127.0.0.3:8001 refused", "sendto=127.0.0.3:8001 refused", "fastopen=127.0.0.3:8001 refused",
			"sendto-connected=127.0.0.3:8001 refused", "tcp=[::ffff:127.0.0.3]:8001 refused", "sendto=[::ffff:127.0.0.3]:8001 refused",
			"tcp=[::1]:8002 refused", "udp=[::1]:8002 refused", "sendto=[::1]:8002 refused", "fastopen=[::1]:8002 refused",
			"tcp=0.0.0.0:8001 refused", "tcp=[::]:8001 refused",
			"source-route=127.0.0.2:8001 refused", "record-route=127.0.0.2:8001 refused", "routing-header=[::1]:8001 refused",
		}},
		{"words", &[]string{"tcp:loopback:8001", "udp:public:8001"}, []string{
			"tcp=127.0.0.3:8001 permitted", "tcp=[::1]:8001 permitted", "sendto=127.0.0.2:8001 refused", "tcp=127.0.0.2:8002 refused",
		}},
		{"every-port", &[]string{"udp:127.0.0.2:*"}, []string{
			"udp=127.0.0.2:8001 permitted", "sendto=127.0.0.2:8002 permitted", "udp=127.0.0.3:8001 refused", "tcp=127.0.0.2:8001 refused",
		}},
		{"nothing", &[]string{}, []string{"tcp=127.0.0.2:8001 refused", "sendto=[::1]:8001 refused"}},
		{"unstated", nil, []string{"tcp=127.0.0.3:8001 permitted", "tcp=[::1]:8002 permitted", "sendto=127.0.0.2:8001 permitted"}},
	}
	var configured []string
	for index, service := range services {
		arguments := []string{`"` + command + `"`, `"reach"`}
		for _, attempt := range attempted(service.verdicts) {
			arguments = append(arguments, `"`+attempt+`"`)
		}
		destinations := ""
		if service.destinations != nil {
			list, err := json.Marshal(*service.destinations)
			if err != nil {
				t.Fatal(err)
			}
			destinations = `, "destinations": ` + string(list)
		}
		configured = append(configured, fmt.Sprintf(`{"name": %q, "command": [%s], "wait": true, "user_number": %d, "group_number": 2000, "allowed_sockets": ["tcp4", "tcp6", "udp4", "udp6"]%s}`,
			service.name, strings.Join(arguments, ", "), 2000+index, destinations))
	}
	file := t.TempDir() + "/confined.json"
	if err := os.WriteFile(file, []byte(`{"services": [`+strings.Join(configured, ", ")+`]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	logged, err := exec.Command(os.Args[0], "run", file, testCgroup(t, "services")).CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, logged)
	}
	for _, service := range services {
		for _, verdict := range service.verdicts {
			if !strings.Contains(string(logged), service.name+": "+verdict+"\n") {
				t.Errorf("%s: the log lacks %q", service.name, verdict)
			}
		}
	}
	if t.Failed() {
		t.Logf("%s", logged)
	}
}

// A socket that an unlimited process made is limited by the process that sends on it, and a change of the
// resolvers changes what the word permits.
func TestDestinationsFollowTheSenderAndTheResolvers(t *testing.T) {
	if !inNewNetworkNamespace(t) {
		return
	}
	listenOnEach(t, "127.0.0.2:53", "127.0.0.3:53")
	resolverFile = t.TempDir() + "/resolv.conf"
	writeResolver := func(address string) {
		if err := os.WriteFile(resolverFile, []byte("# comment\nnameserver "+address+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeResolver("127.0.0.2")
	// The programs attach to the root cgroup, as under PID 1, so they see a socket of any cgroup.
	configured := service{Name: "resolving-" + strconv.Itoa(os.Getpid()), Destinations: &[]string{"resolvers"}}
	resolverRefresh = time.Hour
	if err := attachDestinationFilter(configuration{Services: []service{configured}}); err != nil {
		t.Fatal(err)
	}
	cgroup := serviceCgroup(configured.Name)
	defer removeCgroup(cgroup)
	if err := limitDestinations(configured, cgroup); err != nil {
		t.Fatal(err)
	}
	socket, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	inherited := os.NewFile(uintptr(socket), "socket")
	defer inherited.Close()
	command := reachableCommand(t)
	expect := func(verdicts ...string) {
		directory, err := os.Open(cgroup)
		if err != nil {
			t.Fatal(err)
		}
		defer directory.Close()
		sender := exec.Command(command, append([]string{"reach"}, attempted(verdicts)...)...)
		sender.ExtraFiles = []*os.File{inherited}
		sender.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(directory.Fd())}
		output, err := sender.CombinedOutput()
		if want := strings.Join(verdicts, "\n") + "\n"; err != nil || string(output) != want {
			t.Errorf("%v: got %q, want %q", err, output, want)
		}
	}
	expect("udp=127.0.0.2:53 permitted", "tcp=127.0.0.2:53 permitted", "udp=127.0.0.3:53 refused", "inherited=127.0.0.2:53 permitted", "inherited=127.0.0.3:53 refused")
	writeResolver("127.0.0.3")
	if err := refreshResolvers(); err != nil {
		t.Fatal(err)
	}
	expect("udp=127.0.0.3:53 permitted", "udp=127.0.0.2:53 refused", "inherited=127.0.0.2:53 refused")
}
