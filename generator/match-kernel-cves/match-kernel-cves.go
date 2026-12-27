// The match-kernel-cves command lists, for each service of a confined.json, the CVEs of the Linux kernel that
// affect a release and lie in source files whose code the service's settings let it reach. It reads only local
// files, with the CVEs from a clone of the kernel's security vulns repository. docs/kernel-cves.md states what a match means.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"maps"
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

// kernelConfiguration returns the symbols that a .config turns on. It takes only a whole configuration, because
// a symbol absent from a fragment would drop code that the kernel holds.
func kernelConfiguration(path string) (map[string]bool, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	enabled, whole := map[string]bool{}, false
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		whole = whole || strings.HasPrefix(line, "# Linux/") && strings.HasSuffix(line, "Kernel Configuration")
		if symbol, value, set := strings.Cut(line, "="); set && (value == "y" || value == "m") {
			enabled[strings.TrimPrefix(symbol, "CONFIG_")] = true
		}
	}
	if scanner.Err() == nil && !whole {
		return nil, fmt.Errorf("%s is no whole .config, which holds a \"Kernel Configuration\" heading", path)
	}
	return enabled, scanner.Err()
}

// sourceRow returns the row with the longest prefix of the path, where "fs/*" covers the files directly in fs/.
func sourceRow(path string) (found row, ok bool) {
	for _, candidate := range rows {
		directory, direct := strings.CutSuffix(candidate.prefix, "*")
		rest, matches := strings.CutPrefix(path, directory)
		if matches && (!direct || !strings.Contains(rest, "/")) && len(candidate.prefix) > len(found.prefix) {
			found, ok = candidate, true
		}
	}
	return found, ok
}

// A verdict is where one record lands. Each record takes the first that one of its files earns.
type verdict int

const (
	everyProcess verdict = iota
	someService
	unclassified
	blockedByInit
	noService
	notBuilt
	verdicts
)

var verdictNames = [verdicts]string{"run for every service, which no setting removes", "reached by a service's settings",
	"unclassified, so not judged", "kept from every service by a setting of the init", "reached by no service", "not built"}

// A match holds in findings, for each service, the records of each row under the settings that remove its reach,
// and in areas the count of unclassified records by the first two parts of a file's path.
type match struct {
	findings           map[string]map[string][]string
	everyProcess       map[string][]string
	blocked            map[string][]string
	areas              map[string]int
	counts             [verdicts]int
	records, affecting int
	withoutMainlineFix map[string]bool
	titles             map[string]string
}

func matchRecords(records []record, release version, architecture string, enabled map[string]bool, services []service, filesystems map[string]string) match {
	found := match{findings: map[string]map[string][]string{}, everyProcess: map[string][]string{}, blocked: map[string][]string{},
		areas: map[string]int{}, records: len(records), withoutMainlineFix: map[string]bool{}, titles: map[string]string{}}
	for _, candidate := range records {
		affected, withoutMainlineFix := candidate.affects(release)
		if !affected {
			continue
		}
		found.affecting++
		identifier := candidate.identifier
		found.withoutMainlineFix[identifier] = withoutMainlineFix
		result := notBuilt
		var coreAreas, blockers []string
		reached := map[string][]string{}
		unclassifiedAreas := map[string]bool{}
		files := candidate.sourceFiles()
		// The names that stand for a record without a program file and for an unreadable path match no row, so
		// such a record lands in unclassified.
		if len(files) == 0 {
			files = []string{"no program file"}
		}
		for _, file := range files {
			parts := strings.SplitN(file, "/", 3)
			if parts[0] == "arch" && len(parts) > 2 && parts[1] != map[string]string{"arm64": "arm64", "amd64": "x86"}[architecture] && architectureOptions[parts[1]] != "" {
				continue
			}
			source, classified := sourceRow(file)
			if classified && enabled != nil && source.buildOption != nil && !enabled[*source.buildOption] {
				continue
			}
			switch {
			case !classified || !source.everyProcess && source.blocked == nil && source.access == nil:
				unclassifiedAreas[strings.Join(parts[:min(2, len(parts))], "/")] = true
				result = min(result, unclassified)
			case source.everyProcess:
				coreAreas = append(coreAreas, source.prefix)
				result = everyProcess
			case source.blocked != nil:
				blockers = append(blockers, *source.blocked)
				result = min(result, blockedByInit)
			default:
				result = min(result, noService)
				for _, configured := range services {
					if removals, ok := configured.reach(*source.access, architecture, filesystems); ok {
						key := source.prefix + ": " + strings.Join(removals, ", or ")
						reached[configured.Name] = append(reached[configured.Name], key)
						result = min(result, someService)
					}
				}
			}
		}
		found.counts[result]++
		switch result {
		case everyProcess:
			for _, area := range slices.Compact(coreAreas) {
				found.everyProcess[area] = append(found.everyProcess[area], identifier)
			}
		case someService:
			for name, keys := range reached {
				if found.findings[name] == nil {
					found.findings[name] = map[string][]string{}
				}
				slices.Sort(keys)
				for _, key := range slices.Compact(keys) {
					found.findings[name][key] = append(found.findings[name][key], identifier)
				}
			}
		case unclassified:
			for area := range unclassifiedAreas {
				found.areas[area]++
			}
		case blockedByInit:
			for _, setting := range slices.Compact(blockers) {
				found.blocked[setting] = append(found.blocked[setting], identifier)
			}
		}
		if result <= someService || result == blockedByInit {
			found.titles[identifier] = candidate.Containers.CNA.Title
		}
	}
	return found
}

// identifiers joins them, each without a mainline fix on record marked with a star.
func (found match) identifiers(listed []string) string {
	slices.Sort(listed)
	marked := make([]string, len(listed))
	for index, identifier := range listed {
		marked[index] = identifier
		if found.withoutMainlineFix[identifier] {
			marked[index] += "*"
		}
	}
	return strings.Join(marked, " ")
}

// The number of unclassified areas that the output names.
const namedAreas = 15

func (found match) print(report io.Writer, services []service) {
	fmt.Fprintf(report, "%d of %d records affect this release. Of those, by the source files that each names:\n", found.affecting, found.records)
	for result, name := range verdictNames {
		fmt.Fprintf(report, "%6d %s\n", found.counts[result], name)
	}
	fmt.Fprintln(report, "docs/kernel-cves.md states what a match and a star mean, and an unclassified record may be within reach.")
	var guessed []string
	for _, configured := range services {
		if configured.unknownSystemCalls() {
			guessed = append(guessed, configured.Name)
		}
	}
	if len(guessed) > 0 {
		fmt.Fprintf(report, "\nThese services leave allowed_system_calls to generate-configuration, so every call was assumed. Match its output instead for: %s\n", strings.Join(guessed, ", "))
	}
	section := func(heading string, areas map[string][]string) {
		if len(areas) == 0 {
			return
		}
		fmt.Fprintf(report, "\n%s\n", heading)
		for _, area := range slices.Sorted(maps.Keys(areas)) {
			fmt.Fprintf(report, "  %s\n    %s\n", area, found.identifiers(areas[area]))
		}
	}
	section("Every service (no confined.json setting removes these):", found.everyProcess)
	for _, configured := range services {
		section(fmt.Sprintf("Service %s (each change that \"or\" separates removes the reach of its source files):", configured.Name), found.findings[configured.Name])
	}
	section("Kept from every service by the init:", found.blocked)
	if len(found.areas) > 0 {
		areas := slices.SortedFunc(maps.Keys(found.areas), func(first, second string) int {
			if found.areas[first] != found.areas[second] {
				return found.areas[second] - found.areas[first]
			}
			return strings.Compare(first, second)
		})
		fmt.Fprintf(report, "\nUnclassified records by the area of their files, the %d largest of %d:\n", min(namedAreas, len(areas)), len(areas))
		for _, area := range areas[:min(namedAreas, len(areas))] {
			fmt.Fprintf(report, "%6d %s\n", found.areas[area], area)
		}
	}
	if len(found.titles) > 0 {
		fmt.Fprintln(report, "\nTitles of the records listed above:")
		for _, identifier := range slices.Sorted(maps.Keys(found.titles)) {
			fmt.Fprintf(report, "  %s %s\n", identifier, found.titles[identifier])
		}
	}
}

func run(report io.Writer, kernelConfigurationPath, architecture, release, vulnsDirectory, configurationPath string) error {
	if architecture != "arm64" && architecture != "amd64" {
		return fmt.Errorf("the architecture is arm64 or amd64, unlike %q", architecture)
	}
	// A distribution's release ends in its own version after a dash or a plus.
	upstream, suffix, _ := strings.Cut(strings.ReplaceAll(release, "+", "-"), "-")
	parsed, ok := parseVersion(upstream)
	if !ok || strings.HasPrefix(suffix, "rc") {
		return fmt.Errorf("the kernel release is a released version, such as 7.3 or 7.3.11, unlike %q", release)
	}
	var enabled map[string]bool
	if kernelConfigurationPath != "" {
		var err error
		if enabled, err = kernelConfiguration(kernelConfigurationPath); err != nil {
			return err
		}
	}
	content, err := os.ReadFile(configurationPath)
	if err != nil {
		return err
	}
	services, filesystems, err := readConfiguration(content)
	if err != nil {
		return fmt.Errorf("%s: %w", configurationPath, err)
	}
	records, err := readRecords(vulnsDirectory)
	if err != nil {
		return err
	}
	fmt.Fprintf(report, "The match is for kernel %s on %s, and it uses %s a kernel configuration.\n", release, architecture, map[bool]string{false: "without", true: "with"}[enabled != nil])
	matchRecords(records, parsed, architecture, enabled, services, filesystems).print(report, services)
	return nil
}

func main() {
	// No file has the empty path, so the empty default stands outside the paths that the flag takes.
	kernelConfigurationPath := flag.String("kernel-config", "", "the kernel's .config, to drop code that the kernel lacks")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: match-kernel-cves [-kernel-config <.config>] <architecture> <kernel release> <vulns directory> <configuration file>")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 4 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(os.Stdout, *kernelConfigurationPath, flag.Arg(0), flag.Arg(1), flag.Arg(2), flag.Arg(3)); err != nil {
		fmt.Fprintln(os.Stderr, "match-kernel-cves:", err)
		os.Exit(1)
	}
}
