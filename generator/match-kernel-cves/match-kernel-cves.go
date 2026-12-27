// The match-kernel-cves command lists the CVEs of the Linux kernel that affect a release. It reads only local files,
// with the CVEs from a clone of the kernel's security vulns repository.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

type version [3]int

// The patterns are compiled once, because the command matches them against every record.
var releasePattern = regexp.MustCompile(`^([0-9]+)(?:\.([0-9]+))?(?:\.([0-9]+))?$`)

func parseVersion(text string) (parsed version, ok bool) {
	match := releasePattern.FindStringSubmatch(text)
	if match == nil {
		return parsed, false
	}
	for index, part := range match[1:] {
		parsed[index], _ = strconv.Atoi(part)
	}
	return parsed, true
}

// versionRange is one entry of a record's versions list. The CVE record format names the key versionType, and the
// field VersionType keeps that name, suffix included, so that one name covers both.
type versionRange struct {
	Version         string  `json:"version"`
	LessThan        *string `json:"lessThan"`
	LessThanOrEqual *string `json:"lessThanOrEqual"`
	Status          string  `json:"status"`
	VersionType     string  `json:"versionType"`
}

// holds reports whether the range holds the release. A range that it cannot read holds none.
func (r versionRange) holds(release version) bool {
	lowest, ok := parseVersion(r.Version)
	if !ok {
		return false
	}
	if r.LessThan == nil && r.LessThanOrEqual == nil {
		return release == lowest
	}
	if slices.Compare(release[:], lowest[:]) < 0 {
		return false
	}
	switch {
	case r.LessThan != nil:
		end, ok := parseVersion(*r.LessThan)
		return ok && slices.Compare(release[:], end[:]) < 0
	default:
		last := *r.LessThanOrEqual
		if last == "*" {
			return true
		}
		if line, isLine := strings.CutSuffix(last, ".*"); isLine {
			end, ok := parseVersion(line)
			return ok && release[0] == end[0] && release[1] == end[1]
		}
		end, ok := parseVersion(last)
		return ok && slices.Compare(release[:], end[:]) <= 0
	}
}

type record struct {
	identifier string
	Containers struct {
		CNA struct {
			Title    string `json:"title"`
			Affected []struct {
				DefaultStatus string         `json:"defaultStatus"`
				ProgramFiles  []string       `json:"programFiles"`
				Versions      []versionRange `json:"versions"`
			} `json:"affected"`
		} `json:"cna"`
	} `json:"containers"`
}

// affects reports whether the record affects the release, and whether the record lacks a mainline release with
// the fix. A record without release numbers affects every release, because nothing clears one.
func (r record) affects(release version) (affected, withoutMainlineFix bool) {
	releaseNumbers, mainlineFix := false, false
	for _, block := range r.Containers.CNA.Affected {
		if slices.ContainsFunc(block.Versions, func(v versionRange) bool { return v.VersionType == "git" }) || len(block.Versions) == 0 {
			continue
		}
		releaseNumbers = true
		status := block.DefaultStatus
		// The status of the first range that holds the release wins.
		if index := slices.IndexFunc(block.Versions, func(v versionRange) bool { return v.holds(release) }); index >= 0 {
			status = block.Versions[index].Status
		}
		for _, listed := range block.Versions {
			mainlineFix = mainlineFix || listed.VersionType == "original_commit_for_fix"
		}
		affected = affected || status != "unaffected"
	}
	if !releaseNumbers {
		return true, true
	}
	return affected, affected && !mainlineFix
}

// The paths of a record come from outside, so only a path of these characters reaches the output.
var sourcePathPattern = regexp.MustCompile(`^[A-Za-z0-9_.+,/-]+$`)

// sourceFiles returns the files of the record's programFiles, and keeps headers, documentation, and samples only
// where programFiles names nothing else.
func (r record) sourceFiles() []string {
	var files, headersDocumentationAndSamples []string
	for _, block := range r.Containers.CNA.Affected {
		for _, file := range block.ProgramFiles {
			switch {
			case !sourcePathPattern.MatchString(file):
				// A path with a character outside sourcePathPattern goes under this name, which keeps its record listed.
				files = append(files, "unreadable path")
			case strings.HasPrefix(file, "include/") || strings.HasPrefix(file, "Documentation/") || strings.HasPrefix(file, "samples/"):
				headersDocumentationAndSamples = append(headersDocumentationAndSamples, file)
			default:
				files = append(files, file)
			}
		}
	}
	if len(files) == 0 {
		files = headersDocumentationAndSamples
	}
	slices.Sort(files)
	return slices.Compact(files)
}

var identifierPattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]+$`)

// readRecords reads the files cve/published/<year>/CVE-*.json of a clone of the vulns repository.
func readRecords(directory string) ([]record, error) {
	paths, err := filepath.Glob(filepath.Join(directory, "cve", "published", "*", "CVE-*.json"))
	if err != nil {
		return nil, err
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("%s has an empty cve/published directory", directory)
	}
	records := make([]record, 0, len(paths))
	for _, path := range paths {
		identifier := strings.TrimSuffix(filepath.Base(path), ".json")
		if !identifierPattern.MatchString(identifier) {
			return nil, fmt.Errorf("%q: a record's file name is CVE-<year>-<number>.json", path)
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		read := record{identifier: identifier}
		if err := json.Unmarshal(content, &read); err != nil {
			return nil, fmt.Errorf("%s: %w", identifier, err)
		}
		read.Containers.CNA.Title = strings.Map(func(character rune) rune {
			if unicode.IsPrint(character) {
				return character
			}
			return ' '
		}, read.Containers.CNA.Title)
		records = append(records, read)
	}
	return records, nil
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: match-kernel-cves <kernel release> <vulns directory>")
		os.Exit(2)
	}
	release, ok := parseVersion(os.Args[1])
	if !ok {
		fmt.Fprintf(os.Stderr, "match-kernel-cves: the kernel release is a released version, such as 7.3 or 7.3.11, unlike %q\n", os.Args[1])
		os.Exit(1)
	}
	records, err := readRecords(os.Args[2])
	if err != nil {
		fmt.Fprintln(os.Stderr, "match-kernel-cves:", err)
		os.Exit(1)
	}
	for _, candidate := range records {
		if affected, withoutMainlineFix := candidate.affects(release); affected {
			fmt.Println(candidate.identifier, withoutMainlineFix, candidate.Containers.CNA.Title, candidate.sourceFiles())
		}
	}
}
