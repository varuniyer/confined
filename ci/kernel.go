package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
)

// rootPartition is the UUID of the image's root partition, the second of its two, which the kernel's built-in
// command line names.
const rootPartition = "c0f1ed00-7c1a-4d0e-9b1f-5e7a1e0c1a11"

var release = regexp.MustCompile(`\A([0-9]+)\.([0-9]+)(?:\.([0-9]+))?\z`)

// checkVersion fails unless the Makefile states the release, because the signature covers the tar alone and a
// server can offer an older signed one under a newer name.
func checkVersion(makefile, version string) error {
	parts := release.FindStringSubmatch(version)
	if parts == nil {
		return errors.New(version + " is no kernel release")
	}
	if parts[3] == "" {
		parts[3] = "0"
	}
	if !strings.Contains(makefile, "\nVERSION = "+parts[1]+"\nPATCHLEVEL = "+parts[2]+"\nSUBLEVEL = "+parts[3]+"\nEXTRAVERSION =\n") {
		return fmt.Errorf("the source's Makefile states another release than %s", version)
	}
	return nil
}

// checkFragment fails unless the configuration holds each option of the fragment, since olddefconfig drops an
// option whose dependencies are unmet.
func checkFragment(configuration, fragment string) error {
	for _, line := range strings.Split(fragment, "\n") {
		if name, found := strings.CutPrefix(line, "# CONFIG_"); found {
			name = "\nCONFIG_" + strings.TrimSuffix(name, " is not set") + "="
			if strings.Contains("\n"+configuration, name) {
				return fmt.Errorf("the configuration sets %s", strings.Trim(name, "\n="))
			}
		} else if strings.HasPrefix(line, "CONFIG_") && !strings.Contains("\n"+configuration, "\n"+line+"\n") {
			return fmt.Errorf("the configuration lacks %s", line)
		}
	}
	return nil
}

// expiries returns the expiry time of each key and subkey of the listing of "gpg --show-keys --with-colons" that
// has one.
func expiries(listing string) map[string]int64 {
	found := map[string]int64{}
	var expiry *int64
	for _, line := range strings.Split(listing, "\n") {
		fields := strings.Split(line, ":")
		switch {
		case len(fields) > 6 && (fields[0] == "pub" || fields[0] == "sub"):
			expiry = nil
			if seconds, err := strconv.ParseInt(fields[6], 10, 64); err == nil {
				expiry = &seconds
			}
		case len(fields) > 9 && fields[0] == "fpr" && expiry != nil:
			found[fields[9]] = *expiry
		}
	}
	return found
}

// checkStatus fails unless gpgv's status output reports a signature that counts. gpgv succeeds on a signature of a
// revoked or expired key, so this refuses the first, and the second when its key had expired at the signing time.
func checkStatus(status string, expiry map[string]int64) error {
	counted, verdict := 0, ""
	for _, line := range strings.Split(status, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "[GNUPG:]" {
			continue
		}
		switch keyword := fields[1]; keyword {
		case "NEWSIG":
			verdict = ""
		case "GOODSIG", "EXPKEYSIG":
			verdict = keyword
		case "REVKEYSIG", "EXPSIG", "BADSIG":
			return errors.New("gpgv reports " + strings.Join(fields[1:], " "))
		case "VALIDSIG":
			// The arguments are the signing key's fingerprint, the date, the time, and last the primary key's fingerprint.
			if len(fields) < 12 {
				return errors.New("gpgv reports a short VALIDSIG")
			}
			signed, err := strconv.ParseInt(fields[4], 10, 64)
			if err != nil {
				return err
			}
			if verdict == "" {
				return errors.New("gpgv reports no verdict on the signature of " + fields[2])
			}
			if verdict == "EXPKEYSIG" {
				end, known := expiry[fields[2]]
				if primary, ok := expiry[fields[len(fields)-1]]; ok && (!known || primary < end) {
					end, known = primary, true
				}
				if !known || signed >= end {
					return errors.New("the key " + fields[2] + " had expired when it signed")
				}
			}
			counted++
		}
	}
	if counted == 0 {
		return errors.New("gpgv reports no valid signature")
	}
	return nil
}

// buildKernel compiles kernel.org's newest stable release with the fragment of source's ci directory, under scratch,
// and returns the path of its Image.
func buildKernel(source, scratch string) (string, error) {
	request, err := http.NewRequest(http.MethodGet, "https://www.kernel.org/releases.json", nil)
	if err != nil {
		return "", err
	}
	answer, err := content(request)
	if err != nil {
		return "", err
	}
	var index struct {
		LatestStable struct{ Version string } `json:"latest_stable"`
	}
	if err := json.Unmarshal(answer, &index); err != nil {
		return "", err
	}
	version := index.LatestStable.Version
	if !release.MatchString(version) {
		return "", fmt.Errorf("kernel.org names the release %q", version)
	}
	fmt.Println("ci: the newest stable kernel is Linux", version)
	// The directory of a release on cdn.kernel.org carries its major version.
	address := "https://cdn.kernel.org/pub/linux/kernel/v" + version[:strings.Index(version, ".")] + ".x/linux-" + version
	tar := filepath.Join(scratch, filepath.Base(address)) + ".tar"
	signature := tar + ".sign"
	if err := errors.Join(download(address+".tar.xz", tar+".xz"), download(address+".tar.sign", signature)); err != nil {
		return "", err
	}
	if err := run("", nil, "xz", "--decompress", tar+".xz"); err != nil {
		return "", err
	}
	// The signature covers the tar, and gpgv reads the keys in binary.
	signingKeys, keyring := filepath.Join(source, "ci/linux-signing-keys.asc"), filepath.Join(scratch, "keyring.gpg")
	if err := run("", nil, "gpg", "--homedir", scratch, "--batch", "--yes", "--output", keyring, "--dearmor", signingKeys); err != nil {
		return "", err
	}
	status, err := exec.Command("gpgv", "--status-fd", "1", "--keyring", keyring, signature, tar).Output()
	if err != nil {
		return "", fmt.Errorf("gpgv refuses %s: %w", tar, err)
	}
	listing, err := exec.Command("gpg", "--homedir", scratch, "--batch", "--with-colons", "--show-keys", signingKeys).Output()
	if err != nil {
		return "", fmt.Errorf("gpg fails to list the signing keys: %w", err)
	}
	if err := checkStatus(string(status), expiries(string(listing))); err != nil {
		return "", err
	}
	tree := filepath.Join(scratch, "linux")
	if err := os.Mkdir(tree, 0o755); err != nil {
		return "", err
	}
	if err := run("", nil, "tar", "-xf", tar, "-C", tree, "--strip-components=1", "--no-same-owner"); err != nil {
		return "", err
	}
	if err := os.Remove(tar); err != nil {
		return "", err
	}
	makefile, err := os.ReadFile(tree + "/Makefile")
	if err != nil {
		return "", err
	}
	if err := checkVersion(string(makefile), version); err != nil {
		return "", err
	}
	make := func(targets ...string) error { return run(tree, nil, "make", targets...) }
	if err := make("defconfig", "virt.config", "hardening.config"); err != nil {
		return "", err
	}
	fragment, err := os.ReadFile(filepath.Join(source, "ci/kernel.config"))
	if err != nil {
		return "", err
	}
	fragment = append(fragment, "CONFIG_CMDLINE=\"console=ttyS0,115200n8 root=PARTUUID="+rootPartition+" rootfstype=ext4 rootwait rw init=/usr/lib/confined/init panic=10\"\n"...)
	configuration, err := os.ReadFile(tree + "/.config")
	if err != nil {
		return "", err
	}
	// A later line of a configuration overrides an earlier one of its option.
	if err := os.WriteFile(tree+"/.config", append(configuration, fragment...), 0o644); err != nil {
		return "", err
	}
	if err := make("olddefconfig"); err != nil {
		return "", err
	}
	if configuration, err = os.ReadFile(tree + "/.config"); err != nil {
		return "", err
	}
	if err := checkFragment(string(configuration), string(fragment)); err != nil {
		return "", err
	}
	return tree + "/arch/arm64/boot/Image", make("-j"+strconv.Itoa(runtime.NumCPU()), "Image")
}
