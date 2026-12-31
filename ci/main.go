// Command ci is confined's CI. On the CI image, ci run does the work that the instance's Phase tag names, and ci
// bootstrap makes the first image in a chroot of the tree of sealed-Go-Linux's source-builder stage.
package main

import (
	"confined/init/loopback"
	"confined/init/stream-links"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"signed-go-build/githubrelease"
)

// work and temporary are on the scratch volume, which the run formats. systemPath holds the image's commands.
const work, temporary, systemPath = "/var/work", "/var/tmp", "/usr/sbin:/usr/bin"

// waitFor calls attempt once a second until it succeeds or the time runs out.
func waitFor(limit time.Duration, attempt func() error) error {
	for end := time.Now().Add(limit); ; time.Sleep(time.Second) {
		err := attempt()
		if err == nil || time.Now().After(end) {
			return err
		}
	}
}

// blankDisk returns a disk of the given size without partitions, which tells a new volume from the root's.
func blankDisk(sys string, gibibytes int64) (string, error) {
	entries, err := os.ReadDir(sys + "/block")
	if err != nil {
		return "", err
	}
	for _, entry := range entries {
		// The size file of a disk counts sectors of 512 bytes, and a partition's directory lies in its disk's directory.
		sectors, err := os.ReadFile(sys + "/block/" + entry.Name() + "/size")
		if err != nil {
			return "", err
		}
		partitions, err := filepath.Glob(sys + "/block/" + entry.Name() + "/*/partition")
		if err != nil {
			return "", err
		}
		if len(partitions) == 0 && strings.TrimSpace(string(sectors)) == strconv.FormatInt(gibibytes<<21, 10) {
			return "/dev/" + entry.Name(), nil
		}
	}
	return "", fmt.Errorf("ci finds no blank disk of %d GiB", gibibytes)
}

// prepare gives the instance what systemd and udev would: the links of /dev and a /var on the scratch volume.
func prepare() error {
	// The tests connect to 127.0.0.1, and lo starts down.
	socket, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(socket)
	if err := errors.Join(loopback.BringUp(socket), streamlinks.Make()); err != nil {
		return err
	}
	var scratch string
	if err := waitFor(time.Minute, func() (err error) {
		// The launch attaches a scratch volume of 40 GiB beside the root volume.
		scratch, err = blankDisk("/sys", 40)
		return err
	}); err != nil {
		return err
	}
	if err := run("", nil, "mke2fs", "-q", "-F", "-t", "ext4", scratch); err != nil {
		return err
	}
	if err := syscall.Mount(scratch, "/var", "ext4", 0, ""); err != nil {
		return fmt.Errorf("the mount of /var failed: %w", err)
	}
	return errors.Join(makeWorkDirectories(), os.Setenv("PATH", "/usr/local/go/bin:"+systemPath), os.Setenv("CGO_ENABLED", "0"))
}

// Commands write to HOME and TMPDIR, and the root filesystem stays as the image made it.
func makeWorkDirectories() error {
	for _, directory := range []string{work, temporary} {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			return err
		}
	}
	return errors.Join(os.Chmod(temporary, 0o777|os.ModeSticky), os.Setenv("HOME", work), os.Setenv("TMPDIR", temporary))
}

// A distribution's go can default to leaving module checksums unverified, so these have each download verified.
var verifiedModules = []string{"GOPROXY=https://proxy.golang.org", "GOSUMDB=sum.golang.org"}

// newestGo has the image's go command fetch go.dev's newest release as a module, which it verifies against Go's
// checksum database, and returns a copy of its tree that user nobody can read.
func newestGo() (string, error) {
	request, err := http.NewRequest(http.MethodGet, "https://go.dev/VERSION?m=text", nil)
	if err != nil {
		return "", err
	}
	answer, err := content(request)
	if err != nil {
		return "", err
	}
	version, _, _ := strings.Cut(string(answer), "\n")
	if !regexp.MustCompile(`\Ago[0-9]+(\.[0-9]+)*\z`).MatchString(version) {
		return "", fmt.Errorf("go.dev names the release %q", version)
	}
	fmt.Println("ci: go.dev names the release", version)
	prepared := exec.Command("go", "env", "GOROOT")
	prepared.Dir, prepared.Stderr = work, os.Stderr
	prepared.Env = append(append(os.Environ(), "GOTOOLCHAIN="+version), verifiedModules...)
	goRootOutput, err := prepared.Output()
	if err != nil {
		return "", fmt.Errorf("%s: %w", strings.Join(prepared.Args, " "), err)
	}
	goRoot := temporary + "/go"
	if err := run("", nil, "cp", "-a", strings.TrimSpace(string(goRootOutput)), goRoot); err != nil {
		return "", err
	}
	// The module cache's directories are read-only.
	return goRoot, run("", nil, "chmod", "-R", "u+w,a+rX", goRoot)
}

// check runs the repository's checks, which run with every capability. The instance's role bounds what they can do.
func check(source, goRoot string) error {
	// confined as PID 1 refuses user namespaces, and the init's tests make them.
	if err := os.WriteFile("/proc/sys/user/max_user_namespaces", []byte("15000"), 0); err != nil {
		return err
	}
	environment := []string{"PATH=" + goRoot + "/bin:" + systemPath, "GOTOOLCHAIN=local"}
	// The check command leaves out ci, a module of its own that needs signed-go-build and TOML-to-JSON beside the repository.
	for _, arguments := range [][]string{{"vet", "./..."}, {"test", "./..."}} {
		if err := run(source+"/ci", environment, goRoot+"/bin/go", arguments...); err != nil {
			return err
		}
	}
	return run(source, environment, goRoot+"/bin/go", "run", "./check")
}

// run prints what the command prints, in the directory, with the environment added to the process's.
func run(directory string, environment []string, name string, arguments ...string) error {
	prepared := exec.Command(name, arguments...)
	prepared.Dir, prepared.Stdout, prepared.Stderr = directory, os.Stdout, os.Stderr
	prepared.Env = append(os.Environ(), environment...)
	if err := prepared.Run(); err != nil {
		return fmt.Errorf("%s: %w", strings.Join(prepared.Args, " "), err)
	}
	return nil
}

// A run is one instance's work on a commit, as its tags name it.
type runTags struct {
	caller               awsCaller
	phase, runID, bucket string
}

// The console and the log file each receive what this process and its commands print.
func logTo(file string) (func(), error) {
	created, err := os.Create(file)
	if err != nil {
		return nil, err
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	console := os.Stdout
	copied := make(chan struct{})
	go func() {
		io.Copy(io.MultiWriter(created, console), reader)
		close(copied)
	}()
	os.Stdout, os.Stderr = writer, writer
	return func() {
		writer.Close()
		// A process that a test left running holds the pipe open.
		select {
		case <-copied:
		case <-time.After(5 * time.Second):
		}
		os.Stdout, os.Stderr = console, console
		created.Close()
	}, nil
}

func (current runTags) key(name string) string {
	return "runs/" + current.runID + "/" + current.phase + "/" + name
}

func recordStatus(current runTags, state, description string) error {
	var commit, repository, tokenParameter string
	for name, value := range map[string]*string{"Commit": &commit, "GitHubRepository": &repository, "GitHubTokenParameter": &tokenParameter} {
		var err error
		if *value, err = tag(name); err != nil {
			return err
		}
	}
	var held struct{ Parameters []struct{ Value string } }
	if err := current.caller.call("ssm", "AmazonSSM.GetParameters", map[string]any{"Names": []string{tokenParameter}, "WithDecryption": true}, &held); err != nil {
		return err
	}
	if len(held.Parameters) == 0 {
		fmt.Println("ci: Parameter Store lacks the GitHub token, so the run skips its status")
		return nil
	}
	return githubrelease.Client{Token: held.Parameters[0].Value, HTTPClient: httpClient}.CreateCommitStatus(repository, commit, state, "CI", description)
}

func perform(current runTags) error {
	// The boot test of a new image needs only the record that ci runs under its confined.
	if current.phase == "boot" {
		return nil
	}
	if err := current.caller.put(current.bucket, current.key("booted"), nil); err != nil {
		return err
	}
	commit, err := tag("Commit")
	if err != nil {
		return err
	}
	if !regexp.MustCompile(`\A[0-9a-f]{40}\z`).MatchString(commit) {
		return fmt.Errorf("the Commit tag holds %q", commit)
	}
	fmt.Println("ci: the", current.phase, "phase runs commit", commit)
	if current.phase == "status" {
		return recordStatus(current, "failure", "The run "+current.runID+" failed. The stack's log bucket holds its logs.")
	}
	source := work + "/source"
	if err := os.Mkdir(source, 0o755); err != nil {
		return err
	}
	if err := current.caller.checkout("confined", commit, source); err != nil {
		return err
	}
	goRoot, err := newestGo()
	if err != nil {
		return err
	}
	// Go compiles ci and the check command only with these repositories beside the source, where the replace
	// directives of their modules name them.
	for _, repository := range map[string][]string{"check": {"signed-go-build", "TOML-to-JSON", "Go-CI-checks"}, "build": {"signed-go-build", "TOML-to-JSON"}}[current.phase] {
		directory := work + "/" + repository
		if err := os.Mkdir(directory, 0o755); err != nil {
			return err
		}
		if err := current.caller.checkout(repository, "main", directory); err != nil {
			return err
		}
	}
	switch current.phase {
	case "check":
		return check(source, goRoot)
	case "build":
		if err := build(current, source, goRoot); err != nil {
			return err
		}
		if err := recordStatus(current, "success", "The check passed, and the run built the next CI image."); err != nil {
			fmt.Println("ci:", err)
		}
		return nil
	}
	return fmt.Errorf("the Phase tag holds %q", current.phase)
}

// runPhase does the work of the instance's Phase tag, records its log and, on success, its pass, and powers the
// instance off.
func runPhase() error {
	powerOff := func() error {
		syscall.Sync()
		return syscall.Kill(1, syscall.SIGUSR1)
	}
	time.AfterFunc(100*time.Minute, func() { powerOff() })
	err := func() error {
		if err := prepare(); err != nil {
			return err
		}
		var current runTags
		// The first request waits for the DHCP lease.
		if err := waitFor(2*time.Minute, func() (err error) {
			current.caller.region, err = metadata("placement/region")
			return err
		}); err != nil {
			return err
		}
		for name, value := range map[string]*string{"Phase": &current.phase, "Run": &current.runID, "Bucket": &current.bucket} {
			var err error
			if *value, err = tag(name); err != nil {
				return err
			}
		}
		log := work + "/log"
		closeLog, err := logTo(log)
		if err != nil {
			return err
		}
		failed := perform(current)
		if failed != nil {
			fmt.Println("ci:", failed)
		} else {
			release, _ := os.ReadFile("/proc/sys/kernel/osrelease")
			fmt.Println("ci:", current.phase, "passed on Linux", strings.TrimSpace(string(release)))
		}
		closeLog()
		printed, err := os.ReadFile(log)
		if err == nil {
			err = current.caller.put(current.bucket, current.key("log"), printed)
		}
		if err == nil && failed == nil {
			err = current.caller.put(current.bucket, current.key("passed"), nil)
		}
		return errors.Join(failed, err)
	}()
	if err != nil {
		fmt.Fprintln(os.Stderr, "ci:", err)
	}
	return powerOff()
}

func main() {
	var err error
	switch {
	case len(os.Args) == 2 && os.Args[1] == "run":
		err = runPhase()
	case len(os.Args) == 3 && os.Args[1] == "bootstrap" && runtime.GOARCH == "arm64":
		err = bootstrap(os.Args[2])
	default:
		err = errors.New("usage: ci run | bootstrap <checkout>, on arm64")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ci:", err)
		os.Exit(1)
	}
}
