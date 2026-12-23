package main

import (
	"bufio"
	"bytes"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The test binary runs as the proxy when its first argument says so, with a limit of descriptors ahead
// of the proxy's own arguments.
func TestMain(testSuite *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == "as-proxy" {
		descriptors, _ := strconv.ParseUint(os.Args[2], 10, 64)
		syscall.Setrlimit(syscall.RLIMIT_NOFILE, &syscall.Rlimit{Cur: descriptors, Max: descriptors})
		os.Args = os.Args[2:]
		main()
	}
	os.Exit(testSuite.Run())
}

// startProxy returns a proxy of the destinations and its address.
func startProxy(t *testing.T, descriptors string, destinations ...string) (*exec.Cmd, string) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	file, err := listener.(*net.TCPListener).File()
	if err != nil {
		t.Fatal(err)
	}
	proxy := exec.Command(os.Args[0], append([]string{"as-proxy", descriptors}, destinations...)...)
	proxy.ExtraFiles = []*os.File{file}
	proxy.Stderr = new(bytes.Buffer)
	if err := proxy.Start(); err != nil {
		t.Fatal(err)
	}
	listener.Close()
	file.Close()
	t.Cleanup(func() {
		proxy.Process.Kill()
		proxy.Wait()
	})
	return proxy, listener.Addr().String()
}

func TestProxyKeepsItsMemoryUnderARequestOf64MiB(t *testing.T) {
	proxy, address := startProxy(t, "4096")
	client, err := net.Dial("tcp4", address)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.Write([]byte("CONNECT example.org:443 HTTP/1.1\r\n"))
	line := append(bytes.Repeat([]byte("a: "), 1<<20/3), "\r\n"...)
	client.SetWriteDeadline(time.Now().Add(20 * time.Second))
	for range 64 {
		if _, err := client.Write(line); err != nil {
			break
		}
	}
	status, err := os.ReadFile("/proc/" + strconv.Itoa(proxy.Process.Pid) + "/status")
	if err != nil {
		t.Fatal(err)
	}
	most, _ := strconv.Atoi(regexp.MustCompile(`VmHWM:\s+(\d+) kB`).FindStringSubmatch(string(status))[1])
	if most > 32<<10 {
		t.Errorf("the proxy held %d kB at its most, which is above 32 MiB", most)
	}
}

func TestProxyGoesOnAfterItRanOutOfDescriptors(t *testing.T) {
	_, address := startProxy(t, "24")
	var clients []net.Conn
	for range 32 {
		client, err := net.Dial("tcp4", address)
		if err != nil {
			t.Fatal(err)
		}
		clients = append(clients, client)
	}
	time.Sleep(500 * time.Millisecond)
	for _, client := range clients {
		client.Close()
	}
	client, err := net.Dial("tcp4", address)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.SetDeadline(time.Now().Add(5 * time.Second))
	client.Write([]byte("CONNECT example.org:443 HTTP/1.1\r\n\r\n"))
	if answer, err := bufio.NewReader(client).ReadString('\n'); !strings.HasPrefix(answer, "HTTP/1.1 403") {
		t.Errorf("the proxy answered %q %v after 32 clients held it at 24 descriptors", answer, err)
	}
}

func TestProxyRefusesAnAddressThatIsNotPublic(t *testing.T) {
	destinations := []string{
		"0.1.2.3:443", "10.0.0.1:443", "100.64.0.1:443", "100.127.255.254:443", "127.0.0.1:443",
		"169.254.169.254:443", "172.16.0.1:443", "192.0.0.1:443", "192.0.2.1:443", "192.88.99.2:443",
		"192.168.0.1:443", "198.19.255.255:443", "198.51.100.1:443", "203.0.113.1:443", "224.0.0.1:443",
		"240.0.0.1:443", "255.255.255.255:443",
	}
	proxy, address := startProxy(t, "4096", destinations...)
	for _, destination := range destinations {
		client, err := net.Dial("tcp4", address)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		client.SetDeadline(time.Now().Add(15 * time.Second))
		client.Write([]byte("CONNECT " + destination + " HTTP/1.1\r\n\r\n"))
		if answer, err := bufio.NewReader(client).ReadString('\n'); !strings.HasPrefix(answer, "HTTP/1.1 403") {
			t.Fatalf("the proxy answered %q %v for %s", answer, err, destination)
		}
	}
	// A failed connect also answers 403, so the log tells the two apart. Wait completes the log.
	proxy.Process.Kill()
	proxy.Wait()
	for _, destination := range destinations {
		if log := proxy.Stderr.(*bytes.Buffer).String(); !strings.Contains(log, destination+" has no public address") {
			t.Errorf("the proxy logged no refusal of %s as an address that is not public:\n%s", destination, log)
		}
	}
}
