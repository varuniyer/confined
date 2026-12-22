package main

import (
	"confined/init/connection-handling"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// The test binary runs as the limiter when its first argument says so, with a limit of descriptors and
// an idle timeout in milliseconds ahead of the limiter's own arguments.
func TestMain(testSuite *testing.M) {
	if len(os.Args) > 3 && os.Args[1] == "as-limiter" {
		descriptors, _ := strconv.ParseUint(os.Args[2], 10, 64)
		syscall.Setrlimit(syscall.RLIMIT_NOFILE, &syscall.Rlimit{Cur: descriptors, Max: descriptors})
		milliseconds, _ := strconv.Atoi(os.Args[3])
		connectionhandling.IdleTimeout = time.Duration(milliseconds) * time.Millisecond
		os.Args = os.Args[3:]
		main()
	}
	os.Exit(testSuite.Run())
}

// startLimiter returns the address of a limiter in front of a service that sends back what it reads.
func startLimiter(t *testing.T, descriptors, idleMilliseconds string) string {
	service, err := net.Listen("unix", t.TempDir()+"/service")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { service.Close() })
	go func() {
		for {
			accepted, err := service.Accept()
			if err != nil {
				return
			}
			go func() {
				io.Copy(accepted, accepted)
				accepted.Close()
			}()
		}
	}()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	file, err := listener.(*net.TCPListener).File()
	if err != nil {
		t.Fatal(err)
	}
	limiter := exec.Command(os.Args[0], "as-limiter", descriptors, idleMilliseconds, service.Addr().String(), "100000", "100000", "0", "plain", "127.0.0.0/8")
	limiter.ExtraFiles = []*os.File{file}
	limiter.Stderr = os.Stderr
	if err := limiter.Start(); err != nil {
		t.Fatal(err)
	}
	listener.Close()
	file.Close()
	t.Cleanup(func() {
		limiter.Process.Kill()
		limiter.Wait()
	})
	return listener.Addr().String()
}

// joinsToService reports whether the limiter at the address joins a new connection to the service.
func joinsToService(address string) bool {
	client, err := net.Dial("tcp4", address)
	if err != nil {
		return false
	}
	defer client.Close()
	client.SetDeadline(time.Now().Add(5 * time.Second))
	client.Write([]byte("x"))
	_, err = client.Read(make([]byte, 1))
	return err == nil
}

func TestLimiterGoesOnAfterItRanOutOfDescriptors(t *testing.T) {
	address := startLimiter(t, "24", "60000")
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
	// The limiter closes its side of each of the 32 connections some time after the client's side.
	for deadline := time.Now().Add(5 * time.Second); !joinsToService(address); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the limiter joined no connection in the 5 seconds after 32 clients held it at 24 descriptors")
		}
	}
}

func TestLimiterClosesAConnectionBeyondTheMaximumOpenConnections(t *testing.T) {
	address := startLimiter(t, "4096", "60000")
	for range connectionhandling.MaximumOpenConnections {
		client, err := net.Dial("tcp4", address)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
	}
	// The limiter counts a connection once it accepted it, which follows the client's connect.
	time.Sleep(500 * time.Millisecond)
	if joinsToService(address) {
		t.Errorf("the limiter joined a connection beyond %d open ones", connectionhandling.MaximumOpenConnections)
	}
}

func TestLimiterClosesAnIdleConnectionAndKeepsOneThatCarriesData(t *testing.T) {
	address := startLimiter(t, "4096", "400")
	idle, err := net.Dial("tcp4", address)
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	busy, err := net.Dial("tcp4", address)
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	for range 8 {
		time.Sleep(100 * time.Millisecond)
		busy.Write([]byte("x"))
		busy.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := busy.Read(make([]byte, 1)); err != nil {
			t.Fatalf("the limiter closed a connection that carried data every 100 ms: %v", err)
		}
	}
	idle.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := idle.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("a connection without data for 800 ms read %v under an idle timeout of 400 ms", err)
	}
}
