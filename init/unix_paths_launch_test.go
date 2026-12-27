package main

import (
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
)

func init() {
	// connect-unix prints the outcome of a connection to each stream socket, or of a datagram to each path
	// that ends in ".datagram".
	testCommands["connect-unix"] = func(paths []string) {
		for _, path := range paths {
			network := "unix"
			if strings.HasSuffix(path, ".datagram") {
				network = "unixgram"
			}
			var err error
			if network == "unix" {
				_, err = net.Dial(network, path)
			} else {
				var socket int
				socket, err = syscall.Socket(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
				must(err)
				err = syscall.Sendto(socket, []byte("x"), 0, &syscall.SockaddrUnix{Name: path})
			}
			fmt.Println(errors.Is(err, syscall.EACCES), err == nil)
		}
	}
	testCommands["connect-own-socket"] = func(arguments []string) {
		listener, err := net.Listen("unix", arguments[0])
		must(err)
		_, err = net.Dial("unix", listener.Addr().String())
		fmt.Println(err)
	}
}

func launchedOutput(t *testing.T, settings string, arguments ...string) (string, error) {
	output, err := exec.Command(os.Args[0], append([]string{"launch", settings, os.Args[0], "test-command"}, arguments...)...).CombinedOutput()
	return string(output), err
}

func TestLaunchedProcessReachesTheSocketsOfListedDirectoriesAlone(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("a new mount namespace takes user 0")
	}
	// A directory named after the test can pass the length of a socket's path.
	directories := [2]string{}
	for index := range directories {
		directory, err := os.MkdirTemp("", "")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(directory) })
		directories[index] = directory
	}
	allowed, other := directories[0], directories[1]
	for _, path := range []string{allowed + "/stream", other + "/stream"} {
		listener, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
	}
	for _, path := range []string{allowed + "/x.datagram", other + "/x.datagram"} {
		socket, err := net.ListenPacket("unixgram", path)
		if err != nil {
			t.Fatal(err)
		}
		defer socket.Close()
	}
	sockets := []string{"connect-unix", allowed + "/stream", other + "/stream", allowed + "/x.datagram", other + "/x.datagram"}
	const permitted, denied = "false true\n", "true false\n"
	listed := `"connect_unix_paths": ["` + allowed + `"]`
	for settings, expected := range map[string]string{
		`{` + listed + `}`: permitted + denied + permitted + denied,
		// Each socket lies inside a read path, so the Landlock domain alone keeps the process from it.
		`{` + listed + `, "read_paths": ["` + other + `", "/etc"]}`: permitted + denied + permitted + denied,
		`{"read_paths": ["` + allowed + `", "` + other + `"]}`:      denied + denied + denied + denied,
		`{"write_paths": ["` + allowed + `", "` + other + `"]}`:     denied + denied + denied + denied,
		`{"connect_unix_paths": []}`:                                denied + denied + denied + denied,
		`{}`:                                                        permitted + permitted + permitted + permitted,
	} {
		if output, err := launchedOutput(t, settings, sockets...); err != nil || output != expected {
			t.Errorf("under %s the process printed %q %v in place of %q", settings, output, err, expected)
		}
	}
	writable := t.TempDir()
	if output, err := launchedOutput(t, `{"write_paths": ["`+writable+`"]}`, "connect-own-socket", writable+"/own"); err != nil || output != "<nil>\n" {
		t.Errorf("a connection to a socket of the domain itself gave %q %v", output, err)
	}
	if output, err := launchedOutput(t, `{"connect_unix_paths": ["`+allowed+`/stream"]}`, sockets...); err == nil || !strings.Contains(output, "lists directories") {
		t.Errorf("a socket in place of a directory gave %q %v", output, err)
	}
}

func TestLaunchedProcessWritesBelowAListedRootDirectory(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("a new mount namespace takes user 0")
	}
	settings := `{"read_paths": ["/"], "write_paths": ["/"], "execute_paths": ["/"]}`
	if output, err := launchedOutput(t, settings, "connect-own-socket", t.TempDir()+"/own"); err != nil || output != "<nil>\n" {
		t.Errorf("a socket made below the listed root directory gave %q %v", output, err)
	}
}

func TestConnectUnixPathsFailsOnAnOlderKernel(t *testing.T) {
	if _, err := socketPathAccess(&[]string{}, false, 8); err == nil {
		t.Error("connect_unix_paths passed under version 8")
	}
	for _, restrictsFiles := range []bool{false, true} {
		if access, err := socketPathAccess(nil, restrictsFiles, 8); access != 0 || err != nil {
			t.Errorf("without the setting version 8 gave %d %v", access, err)
		}
	}
}

func TestRefusedFileSettings(t *testing.T) {
	for content, expected := range map[string]string{
		`{"services": [{"name": "a", "command": ["/bin/true"], "connect_unix_paths": ["run"]}]}`:                 "other than an absolute path",
		`{"services": [{"name": "a", "command": ["/bin/true"], "allowed_ioctls": [4294967296]}]}`:                "uint32",
		`{"services": [{"name": "a", "command": ["/bin/true"], "outside_domains": true, "allowed_ioctls": []}]}`: "outside_domains",
		`{"services": [{"name": "a", "command": ["/bin/true"], "allowed_ioctls": [0, 4294967295]}]}`:             "",
		`{"drop_privileges": {"user_number": 1, "group_number": 1, "connect_unix_paths": []}}`:                   "connect_unix_paths",
		`{"services": [{"name": "a", "command": ["/bin/true"], "connect_unix_paths": ["/run"]}]}`:                "",
	} {
		var settings configuration
		err := jsonv2.Unmarshal([]byte(content), &settings)
		if err == nil {
			err = settings.refusal()
		}
		if expected == "" && err != nil || expected != "" && (err == nil || !strings.Contains(err.Error(), expected)) {
			t.Errorf("%s gave %v in place of %q", content, err, expected)
		}
	}
}
