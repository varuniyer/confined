package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"confined/generator/systemcallnumbers"
)

func TestReleaseDropsFixedRecords(t *testing.T) {
	records, err := readRecords("testdata/vulns")
	if err != nil {
		t.Fatal(err)
	}
	// Every record but 9 has its fix in 7.3.5 and 7.4.
	for _, text := range []string{"7.3.5", "7.4", "7.4.2"} {
		release, _ := parseVersion(text)
		var affecting []string
		for _, candidate := range records {
			if affected, withoutMainlineFix := candidate.affects(release); affected && withoutMainlineFix {
				affecting = append(affecting, candidate.identifier)
			}
		}
		if len(affecting) != 1 || affecting[0] != "CVE-2026-0009" {
			t.Errorf("%s: %v lack a mainline fix and affect it", text, affecting)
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
			if _, known := systemcallnumbers.ByName["arm64"][name]; !known {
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
