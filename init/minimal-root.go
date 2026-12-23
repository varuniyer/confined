package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"unsafe"
)

// A tree is a detached copy of the mounts at and below path, which holds no symbolic link.
type tree struct {
	path                string
	descriptor          uintptr
	directory, writable bool
}

// enterMinimalRoot moves the calling thread into a mount namespace whose root holds the listed paths, the command's
// file, and the symbolic links on the way to them. Trees outside writePaths mount read-only.
func enterMinimalRoot(command string, readPaths, writePaths []string) error {
	workingDirectory, err := os.Getwd()
	if err != nil {
		return err
	}
	if err := syscall.Unshare(syscall.CLONE_NEWNS); err != nil {
		return fmt.Errorf("unshare: %w", err)
	}
	// A slave receives the later mounts of the init's namespace and passes none back.
	if err := syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_SLAVE, ""); err != nil {
		return fmt.Errorf("making the mounts slaves: %w", err)
	}
	links := map[string]string{}
	entries, err := os.ReadDir("/")
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if target, err := os.Readlink("/" + entry.Name()); err == nil {
			links["/"+entry.Name()] = target
		}
	}
	// resolve records each symbolic link on the way to path and returns the path without links.
	resolve := func(path string) (string, error) {
		for followed := 0; followed < 40; followed++ {
			resolved, rest := "/", strings.Split(strings.TrimPrefix(filepath.Clean(path), "/"), "/")
			for len(rest) > 0 {
				next := filepath.Join(resolved, rest[0])
				status, err := os.Lstat(next)
				if err != nil {
					return "", err
				}
				rest = rest[1:]
				if status.Mode()&os.ModeSymlink == 0 {
					resolved = next
					continue
				}
				target, err := os.Readlink(next)
				if err != nil {
					return "", err
				}
				links[next] = target
				if !filepath.IsAbs(target) {
					target = filepath.Join(resolved, target)
				}
				path, resolved = filepath.Join(append([]string{target}, rest...)...), ""
				break
			}
			if resolved != "" {
				return resolved, nil
			}
		}
		return "", fmt.Errorf("%s: %w", path, syscall.ELOOP)
	}
	var trees []tree
	// The trees open before the new root mounts, which would otherwise hide the sources below it.
	open := func(listed string, writable bool) error {
		path, err := resolve(listed)
		if err != nil {
			return fmt.Errorf("%s: %w", listed, err)
		}
		name, err := syscall.BytePtrFromString(path)
		if err != nil {
			return err
		}
		// The call is open_tree with OPEN_TREE_CLONE, OPEN_TREE_CLOEXEC, and AT_RECURSIVE. AT_FDCWD is -100.
		workingDirectoryDescriptor := -100
		descriptor, _, errno := syscall.Syscall(428, uintptr(workingDirectoryDescriptor), uintptr(unsafe.Pointer(name)), 1|syscall.O_CLOEXEC|0x8000)
		if errno != 0 {
			return fmt.Errorf("%s: open_tree: %w", listed, errno)
		}
		status, err := os.Stat(path)
		if err != nil {
			return err
		}
		trees = append(trees, tree{path, descriptor, status.IsDir(), writable})
		return nil
	}
	for _, path := range writePaths {
		if err := open(path, true); err != nil {
			return err
		}
	}
	for _, path := range append([]string{command}, readPaths...) {
		if err := open(path, false); err != nil {
			return err
		}
	}
	// A parent sorts before the paths below it, so each tree mounts over its parent's copy.
	slices.SortStableFunc(trees, func(first, second tree) int { return strings.Compare(first.path, second.path) })
	// Every source is open, so the new root can cover /proc, which every machine of the init has.
	const root = "/proc"
	if err := syscall.Mount("tmpfs", root, "tmpfs", syscall.MS_NOSUID|syscall.MS_NODEV, "mode=755"); err != nil {
		return fmt.Errorf("mounting the root: %w", err)
	}
	empty, err := syscall.BytePtrFromString("")
	if err != nil {
		return err
	}
	for _, mounted := range trees {
		writableParent := slices.ContainsFunc(trees, func(other tree) bool {
			return other.writable && (other.path == "/" || mounted.path == other.path || strings.HasPrefix(mounted.path, other.path+"/"))
		})
		if !writableParent {
			// The call is mount_setattr with AT_EMPTY_PATH and AT_RECURSIVE, and the attribute is MOUNT_ATTR_RDONLY.
			attributes := [4]uint64{1}
			if _, _, errno := syscall.Syscall6(442, mounted.descriptor, uintptr(unsafe.Pointer(empty)), 0x1000|0x8000, uintptr(unsafe.Pointer(&attributes)), unsafe.Sizeof(attributes), 0); errno != 0 {
				return fmt.Errorf("%s: mount_setattr: %w", mounted.path, errno)
			}
		}
		target := root + mounted.path
		if _, err := os.Lstat(target); err != nil {
			if mounted.directory {
				err = os.MkdirAll(target, 0o755)
			} else if err = os.MkdirAll(filepath.Dir(target), 0o755); err == nil {
				err = os.WriteFile(target, nil, 0o644)
			}
			if err != nil {
				return err
			}
		}
		name, err := syscall.BytePtrFromString(target)
		if err != nil {
			return err
		}
		// The call is move_mount with MOVE_MOUNT_F_EMPTY_PATH. The number is the same on every architecture.
		workingDirectoryDescriptor := -100
		if _, _, errno := syscall.Syscall6(429, mounted.descriptor, uintptr(unsafe.Pointer(empty)), uintptr(workingDirectoryDescriptor), uintptr(unsafe.Pointer(name)), 4, 0); errno != 0 {
			return fmt.Errorf("%s: move_mount: %w", mounted.path, errno)
		}
	}
	for path, target := range links {
		if _, err := os.Lstat(root + path); err == nil {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(root+path), 0o755); err != nil {
			return err
		}
		if err := os.Symlink(target, root+path); err != nil {
			return err
		}
	}
	// With the two arguments alike, pivot_root stacks the old root on the new one, which the unmount then removes.
	if err := os.Chdir(root); err != nil {
		return err
	}
	if err := syscall.Mount("", ".", "", syscall.MS_REMOUNT|syscall.MS_BIND|syscall.MS_RDONLY|syscall.MS_NOSUID|syscall.MS_NODEV, ""); err != nil {
		return fmt.Errorf("making the root read-only: %w", err)
	}
	if err := syscall.PivotRoot(".", "."); err != nil {
		return fmt.Errorf("pivot_root: %w", err)
	}
	if err := syscall.Unmount(".", syscall.MNT_DETACH); err != nil {
		return fmt.Errorf("unmounting the old root: %w", err)
	}
	// The working directory is / where the new root lacks the init's.
	if os.Chdir(workingDirectory) != nil {
		return os.Chdir("/")
	}
	return nil
}
