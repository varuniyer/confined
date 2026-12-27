package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// An imageRoot is a directory that holds an image's unpacked tree, which a process takes as its root in a
// PID namespace of its own. Changes to the tree stay in the directory.
type imageRoot struct {
	Directory        string      `json:"directory"`
	Binds            []imageBind `json:"binds"`
	WorkingDirectory *string     `json:"working_directory"`
}

// An imageBind places the file or tree at Source of the machine at Target of the image. It is read-only
// unless Writable is true.
type imageBind struct {
	Source   string `json:"source"`
	Target   string `json:"target"`
	Writable bool   `json:"writable"`
}

func (root imageRoot) refusal() error {
	paths := []string{root.Directory}
	if root.WorkingDirectory != nil {
		paths = append(paths, *root.WorkingDirectory)
	}
	for _, bind := range root.Binds {
		paths = append(paths, bind.Source, bind.Target)
	}
	for _, path := range paths {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return fmt.Errorf("image_root: the path %q is other than an absolute path without '.', '..', and a doubled or last slash", path)
		}
	}
	return nil
}

// enterImageRoot moves the calling thread into a mount namespace whose root is the image's directory, with a
// protected /proc of the caller's PID namespace, a private /dev with the devices, an empty /sys, and the binds.
func enterImageRoot(root imageRoot, devices []string) error {
	if err := enterMountNamespace(); err != nil {
		return err
	}
	if err := syscall.Mount(root.Directory, root.Directory, "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
		return fmt.Errorf("%s: %w", root.Directory, err)
	}
	// The sources open before the root changes, and their targets resolve after it, so a symbolic link of the
	// image resolves inside the image alone.
	openedDevices, err := openDevices(devices)
	if err != nil {
		return err
	}
	trees := make([]tree, len(root.Binds))
	for index, bind := range root.Binds {
		if trees[index], err = openTree(bind.Source, bind.Writable); err != nil {
			return fmt.Errorf("%s: %w", bind.Source, err)
		}
		if !bind.Writable {
			if err := trees[index].makeReadOnlyPrivate(); err != nil {
				return err
			}
		}
	}
	if err := os.Chdir(root.Directory); err != nil {
		return err
	}
	if err := syscall.PivotRoot(".", "."); err != nil {
		return fmt.Errorf("pivot_root: %w", err)
	}
	// The old root is stacked on the new one. Its /proc must stay until the new /proc mounts, because a user
	// namespace may mount proc only while a whole instance of it is visible.
	oldRoot, err := syscall.Open(".", syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	// The working directory is still the old root, and each absolute target is in the new one.
	for _, mounted := range []struct {
		target, filesystem string
		flags              uintptr
	}{
		{"/proc", "proc", syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC},
		{"/sys", "tmpfs", syscall.MS_RDONLY | syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC},
		{"/dev", "", 0},
	} {
		if err := os.Mkdir(mounted.target, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		if mounted.filesystem == "" {
			continue
		}
		if err := syscall.Mount(mounted.filesystem, mounted.target, mounted.filesystem, mounted.flags, ""); err != nil {
			return fmt.Errorf("mounting %s: %w", mounted.target, err)
		}
	}
	// The masks take the image's /dev/null, which the new /dev holds.
	if err := mountDevices(openedDevices); err != nil {
		return err
	}
	if err := protectPaths(); err != nil {
		return err
	}
	if err := syscall.Fchdir(oldRoot); err != nil {
		return err
	}
	if err := syscall.Unmount(".", syscall.MNT_DETACH); err != nil {
		return fmt.Errorf("unmounting the old root: %w", err)
	}
	syscall.Close(oldRoot)
	for index, mounted := range trees {
		if err := mounted.moveTo(root.Binds[index].Target); err != nil {
			return err
		}
	}
	if root.WorkingDirectory == nil {
		return os.Chdir("/")
	}
	return os.Chdir(*root.WorkingDirectory)
}
