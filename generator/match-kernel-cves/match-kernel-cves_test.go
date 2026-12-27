package main

import "testing"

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
