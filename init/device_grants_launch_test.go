package main

import (
	"os"
	"testing"
)

func TestLaunchedProcessWithAPathListUsesItsListedDevicesAlone(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("a new mount namespace takes user 0")
	}
	// The number is RNDGETENTCNT, which every kernel answers on /dev/urandom.
	ioctls := []string{"device-ioctls", "/dev/urandom", "0x80045200"}
	for settings, expected := range map[string]string{
		`{"read_paths": ["/etc"], "devices": ["/dev/urandom"]}`: "errno 0\n",
		// The device is in the root and open for writing, and only devices grants its ioctls.
		`{"write_paths": ["/dev/urandom"]}`:        "permission denied\n",
		`{"read_paths": ["/etc", "/dev/urandom"]}`: "permission denied\n",
		`{"read_paths": ["/etc"]}`:                 "no such file or directory\n",
	} {
		if output, err := launchedOutput(t, settings, ioctls...); err != nil || output != expected {
			t.Errorf("under %s the process printed %q %v in place of %q", settings, output, err, expected)
		}
	}
}
