package main

import (
	packetfilter "confined/init/packet-filter"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// The test runs itself again in a network namespace of its own, where it attaches the filter to loopback
// and supervises a service whose first launch freezes in its cgroup. It takes a kernel that lets it load programs.
func TestAServiceReachesItsRestrictedAddressAfterAStartThatNeverExecuted(t *testing.T) {
	name := os.Getenv("ALLOWANCE_TEST_SERVICE")
	if name == "" {
		if os.Getuid() != 0 {
			t.Skip("a new network namespace takes user 0")
		}
		command := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
		command.Env = append(os.Environ(), fmt.Sprintf("ALLOWANCE_TEST_SERVICE=allowance-test-%d", os.Getpid()))
		command.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, output)
		}
		if strings.Contains(string(output), "--- SKIP") {
			t.Skip("loading a program takes CAP_BPF in the first user namespace")
		}
		return
	}
	socket, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	// The request is an ifreq that names lo and sets IFF_UP, for SIOCSIFFLAGS.
	request := [40]byte{'l', 'o', 16: 1}
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(socket), syscall.SIOCSIFFLAGS, uintptr(unsafe.Pointer(&request))); errno != 0 {
		t.Fatal(errno)
	}
	syscall.Close(socket)
	listener, err := net.Listen("tcp4", "127.0.0.2:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	loopback, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	address := netip.MustParseAddr("127.0.0.2")
	attachedFilter, err = packetfilter.Attach(packetfilter.Rules{TCPPorts: []int{listener.Addr().(*net.TCPAddr).Port}, LowestEphemeralPort: 32768, HighestEphemeralPort: 60999,
		RestrictedAddresses: []netip.Addr{address}}, "/sys/fs/cgroup", []int{loopback.Index})
	if errors.Is(err, syscall.EPERM) {
		t.Skip("loading a program takes CAP_BPF in the first user namespace")
	}
	if err != nil {
		t.Fatal(err)
	}
	loaded.PacketFilter = &packetFilter{RestrictedAddresses: []restrictedAddress{{Address: address, Services: []string{name}}}}
	cgroup := serviceCgroup(name)
	if err := os.Mkdir(cgroup, 0o755); err != nil {
		t.Fatal(err)
	}
	defer func() {
		for deadline := time.Now().Add(time.Second); os.Remove(cgroup) != nil && time.Now().Before(deadline); {
			time.Sleep(10 * time.Millisecond)
		}
	}()
	if err := os.WriteFile(cgroup+"/cgroup.freeze", []byte("1"), 0); err != nil {
		t.Fatal(err)
	}
	// The service's limits take the pids controller.
	os.WriteFile("/sys/fs/cgroup/cgroup.subtree_control", []byte("+pids"), 0)
	firstPause = time.Second
	// The init takes a process that runs its own file for a launch image, so the service runs a copy.
	content, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	command := t.TempDir() + "/service"
	if err := os.WriteFile(command, content, 0o755); err != nil {
		t.Fatal(err)
	}
	go waitForEveryChild()
	started := make(chan error, 1)
	go supervise(service{Name: name, Restart: true, Command: []string{command, "connect-and-stay", listener.Addr().String()}}, started)
	if err := <-started; !errors.Is(err, errNeverExecuted) {
		t.Fatalf("the first start gave %v", err)
	}
	listener.(*net.TCPListener).SetDeadline(time.Now().Add(20 * time.Second))
	connection, err := listener.Accept()
	if err != nil {
		t.Fatalf("the service's next start did not reach the restricted address: %v", err)
	}
	connection.Close()
	os.WriteFile(cgroup+"/cgroup.kill", []byte("1"), 0)
}
