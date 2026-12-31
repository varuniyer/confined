package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	tomltojson "TOML-to-JSON"
)

// installPrograms builds confined's commands and ci from source into the tree and writes the machine's
// configuration. GOPROXY=off admits the standard library, the source's modules, and the checkouts beside the source alone.
func installPrograms(goRoot, source, tree string) error {
	programs := filepath.Join(tree, "usr/lib/confined")
	if err := os.RemoveAll(programs); err != nil {
		return err
	}
	for _, program := range [][3]string{{"init", programs + "/", "./..."}, {"ci", programs + "/ci", "."}} {
		if err := run(filepath.Join(source, program[0]), []string{"CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOPROXY=off", "GOFLAGS=-mod=readonly"},
			goRoot+"/bin/go", "build", "-trimpath", "-buildvcs=false", "-o", program[1], program[2]); err != nil {
			return err
		}
	}
	toml, err := os.ReadFile(filepath.Join(source, "ci/confined.toml"))
	if err != nil {
		return err
	}
	configuration, err := tomltojson.Convert(toml)
	if err != nil {
		return fmt.Errorf("ci/confined.toml: %w", err)
	}
	if err := os.WriteFile(tree+"/etc/confined.json", configuration, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(tree+"/etc/hosts", []byte("127.0.0.1 localhost\n::1 localhost\n"), 0o644); err != nil {
		return err
	}
	// dhcp-client writes the resolvers to this path, which the machine keeps in memory.
	if err := os.Remove(tree + "/etc/resolv.conf"); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.Symlink("/run/resolv.conf", tree+"/etc/resolv.conf"); err != nil {
		return err
	}
	if err := os.RemoveAll(tree + "/usr/local/go"); err != nil {
		return err
	}
	return run("", nil, "cp", "-a", goRoot, tree+"/usr/local/go")
}

// writeDisk partitions the device and writes the kernel to its EFI system partition, as the file that the
// firmware starts without a boot entry, and the tree to its root partition.
func writeDisk(device, kernel, tree, scratch string) error {
	partition := func(number int) string {
		if device[len(device)-1] >= '0' && device[len(device)-1] <= '9' {
			return device + "p" + strconv.Itoa(number)
		}
		return device + strconv.Itoa(number)
	}
	layout := exec.Command("sfdisk", "--quiet", "--wipe", "always", "--wipe-partitions", "always", device)
	layout.Stdin = strings.NewReader("label: gpt\nsize=256MiB, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B\ntype=B921B045-1DF0-41C3-AF44-4C6F280D3FAE, uuid=" + rootPartition + "\n")
	layout.Stdout, layout.Stderr = os.Stdout, os.Stderr
	if err := layout.Run(); err != nil {
		return fmt.Errorf("sfdisk fails on %s: %w", device, err)
	}
	if err := run("", nil, "mkfs.fat", "-F", "32", partition(1)); err != nil {
		return err
	}
	mounted := filepath.Join(scratch, "esp")
	if err := os.MkdirAll(mounted, 0o755); err != nil {
		return err
	}
	if err := syscall.Mount(partition(1), mounted, "vfat", 0, ""); err != nil {
		return fmt.Errorf("mounting the EFI system partition: %w", err)
	}
	err := os.MkdirAll(mounted+"/EFI/BOOT", 0o755)
	if err == nil {
		err = run("", nil, "cp", kernel, mounted+"/EFI/BOOT/BOOTAA64.EFI")
	}
	if err := errors.Join(err, syscall.Unmount(mounted, 0)); err != nil {
		return err
	}
	if err := run("", nil, "mke2fs", "-q", "-F", "-t", "ext4", "-d", tree, partition(2)); err != nil {
		return err
	}
	syscall.Sync()
	return nil
}
