package main

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"confined/generator/systemcallnumbers"
)

func matched(t *testing.T, release, configurationPath string) match {
	t.Helper()
	records, err := readRecords("testdata/vulns")
	if err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile("testdata/confined.json")
	if err != nil {
		t.Fatal(err)
	}
	services, filesystems, err := readConfiguration(content)
	if err != nil {
		t.Fatal(err)
	}
	var enabled map[string]bool
	if configurationPath != "" {
		if enabled, err = kernelConfiguration(configurationPath); err != nil {
			t.Fatal(err)
		}
	}
	parsed, ok := parseVersion(release)
	if !ok {
		t.Fatalf("release %s", release)
	}
	return matchRecords(records, parsed, "arm64", enabled, services, filesystems)
}

func TestEachRecordLandsInOneVerdict(t *testing.T) {
	found := matched(t, "7.3.1", "")
	// 7 is core code beside an unknown driver, 8 is code of another architecture, and 5 is unknown.
	want := [verdicts]int{everyProcess: 1, someService: 5, unclassified: 1, blockedByInit: 1, notBuilt: 1}
	if found.counts != want {
		t.Errorf("counts %v, want %v", found.counts, want)
	}
	for name, findings := range map[string][]string{
		"admin": {
			`fs/ext4/: remove the path lists' /var/lib/admin`,
			`kernel/bpf/: state an allowed_system_calls list without bpf, or remove CAP_BPF from capabilities`,
			`net/bluetooth/: remove allowed_sockets "any"`,
			`net/netfilter/: remove allowed_sockets "any", or remove CAP_NET_ADMIN from capabilities`,
		},
		"clock": {`drivers/ptp/: remove /dev/ptp0 from devices and path lists, or remove 1 from allowed_ioctls`},
	} {
		if got := slices.Sorted(maps.Keys(found.findings[name])); !slices.Equal(got, findings) {
			t.Errorf("%s: %q, want %q", name, got, findings)
		}
	}
	if len(found.findings["narrow"]) != 0 {
		t.Errorf("narrow reaches %v", found.findings["narrow"])
	}
}

func TestReleaseDropsFixedRecords(t *testing.T) {
	// Every record but 9 has its fix in 7.3.5 and 7.4.
	for _, release := range []string{"7.3.5", "7.4", "7.4.2"} {
		if found := matched(t, release, ""); found.affecting != 1 || !found.withoutMainlineFix["CVE-2026-0009"] {
			t.Errorf("%s: %d records affect it", release, found.affecting)
		}
	}
	if found := matched(t, "6.0", ""); found.affecting != 1 {
		t.Errorf("6.0: %d records affect it, and only record 9 was introduced there", found.affecting)
	}
}

func TestKernelConfigurationDropsCodeThatIsNotBuilt(t *testing.T) {
	found := matched(t, "7.3", "testdata/kernel.config")
	// BT is off, so record 3 joins record 8.
	if found.counts[notBuilt] != 2 || found.counts[someService] != 4 {
		t.Errorf("counts %v", found.counts)
	}
	fragment := filepath.Join(t.TempDir(), "fragment")
	if err := os.WriteFile(fragment, []byte("CONFIG_NET=y\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := kernelConfiguration(fragment); err == nil {
		t.Error("a fragment was accepted")
	}
}

func TestOutputNeverCallsUnclassifiedRecordsSafe(t *testing.T) {
	var output strings.Builder
	if err := run(&output, "", "arm64", "7.3.0-300.fc45.aarch64", "testdata/vulns", "testdata/confined.json"); err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"     1 unclassified, so not judged", "     1 drivers/iio", "Service admin"} {
		if !strings.Contains(output.String(), line) {
			t.Errorf("the output lacks %q:\n%s", line, output.String())
		}
	}
	if err := run(&output, "", "arm64", "7.4-rc1", "testdata/vulns", "testdata/confined.json"); err == nil {
		t.Error("a release candidate was accepted")
	}
}

func TestServicesAllowCallsByNameAndByNumber(t *testing.T) {
	services, _, err := readConfiguration([]byte(`{"services": [{"name": "a", "allowed_system_calls": ["bpf", 241]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	// 241 is perf_event_open on arm64.
	if got := services[0].allowedCalls("arm64", []string{"bpf", "perf_event_open", "keyctl"}); !slices.Equal(got, []string{"bpf", "perf_event_open"}) {
		t.Errorf("the service allows %q", got)
	}
}

// A service that the init passes a packet socket runs the code of net/packet/ holding only its listen entry (see
// docs/service-settings.md).
func TestAPassedPacketSocketReachesThePacketCodeWithoutTheCapability(t *testing.T) {
	services, filesystems, err := readConfiguration([]byte(`{"services": [
		{"name": "passed", "listen": ["packet:ipv4:udp:68"], "capabilities": ["CAP_NET_ADMIN"], "allowed_sockets": ["netlink:route"], "allowed_system_calls": ["bind"]},
		{"name": "made", "capabilities": ["CAP_NET_RAW"], "allowed_sockets": ["packet:ipv4"], "allowed_system_calls": ["socket"]},
		{"name": "refused", "allowed_sockets": ["packet:ipv4"], "allowed_system_calls": ["socket"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	for index, want := range [][]string{{"remove listen packet:ipv4:udp:68"}, {"remove allowed_sockets packet:ipv4", "remove CAP_NET_RAW from capabilities"}, nil} {
		if removals, reached := services[index].reach(*rows[slices.IndexFunc(rows, func(tableRow row) bool { return tableRow.prefix == "net/packet/" })].access, "arm64", filesystems); reached != (want != nil) || !slices.Equal(removals, want) {
			t.Errorf("%s: reached %v with the removals %q, want %q", services[index].Name, reached, removals, want)
		}
	}
}

// Every name of the table's rows stands for something, so that a misspelled one is caught.
func TestTableNames(t *testing.T) {
	prefixes := map[string]bool{}
	for _, tableRow := range rows {
		if prefixes[tableRow.prefix] {
			t.Errorf("%s stands twice in the table", tableRow.prefix)
		}
		prefixes[tableRow.prefix] = true
		if tableRow.access == nil {
			continue
		}
		for _, name := range tableRow.access.calls {
			if _, known := systemcallnumbers.SystemCallNumbersByName["arm64"][name]; !known {
				t.Errorf("%s names the unknown system call %s", tableRow.prefix, name)
			}
		}
	}
}

// Go forbids importing a main package, so this test reads the init's source for what the table repeats from it.
func TestTableRepeatsTheInitsValues(t *testing.T) {
	files, err := filepath.Glob("../../init/*.go")
	if err != nil {
		t.Fatal(err)
	}
	var initSource strings.Builder
	for _, file := range files {
		content, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		initSource.Write(content)
	}
	for _, tableRow := range rows {
		if tableRow.blocked != nil {
			name, value, _ := strings.Cut(*tableRow.blocked, "=")
			if !strings.Contains(initSource.String(), fmt.Sprintf("{name: %q, value: %q}", name, value)) {
				t.Errorf("%s names the setting %s, which the init lacks", tableRow.prefix, *tableRow.blocked)
			}
		}
		if tableRow.access == nil {
			continue
		}
		for _, socket := range tableRow.access.sockets {
			if slices.Contains(tableSockets, socket) {
				continue
			}
			protocol, _ := strings.CutPrefix(socket, "netlink:")
			if !strings.Contains(initSource.String(), strconv.Quote(socket)) && !strings.Contains(initSource.String(), "{"+strconv.Quote(protocol)+", ") {
				t.Errorf("%s names the socket %s, which the init lacks", tableRow.prefix, socket)
			}
		}
	}
}

func TestDefaultRefusedCallsRepeatTheInitsTable(t *testing.T) {
	content, err := os.ReadFile("../../init/default-filter.go")
	if err != nil {
		t.Fatal(err)
	}
	for name, capabilities := range defaultRefusedCalls {
		lifted := "0"
		if capabilities != nil {
			quoted := make([]string, len(capabilities))
			for index, capability := range capabilities {
				quoted[index] = strconv.Quote(capability)
			}
			lifted = "listedCapabilities(&[]string{" + strings.Join(quoted, ", ") + "})"
		}
		if !regexp.MustCompile(fmt.Sprintf(`\{"%s", on\w+\([0-9, ]+\), %s\}`, name, regexp.QuoteMeta(lifted))).Match(content) {
			t.Errorf("the init's default filter refuses %s under other capabilities than %v", name, capabilities)
		}
	}
}
