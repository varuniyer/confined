// Package streamlinks makes the links of /dev to a process's descriptors.
package streamlinks

import (
	"errors"
	"io/fs"
	"os"
)

// Make makes /dev/fd, /dev/stdin, /dev/stdout, and /dev/stderr. It keeps an existing one, as the /dev of a
// running machine can hold them.
func Make() error {
	for name, target := range map[string]string{"fd": "/proc/self/fd", "stdin": "/proc/self/fd/0", "stdout": "/proc/self/fd/1", "stderr": "/proc/self/fd/2"} {
		if err := os.Symlink(target, "/dev/"+name); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
	}
	return nil
}
