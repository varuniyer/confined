package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// A rule is one entry of a call's list in allowed_arguments.
type rule map[string][]uint64

// argumentRules returns the rules of each call from the "argument" lines of a list of go-system-calls, without
// the arguments that an "unrestricted" line names, and those lines by call.
func argumentRules(list string) (map[string][]rule, map[string][]string, error) {
	// values holds, by call and by the value of a leading level argument, the values of each other argument.
	values := map[string]map[string]map[string][]uint64{}
	unrestricted := map[string][]string{}
	for _, line := range strings.Split(list, "\n") {
		fields := strings.Fields(line)
		if len(fields) > 2 && fields[0] == "unrestricted" {
			unrestricted[fields[1]] = append(unrestricted[fields[1]], strings.TrimPrefix(line, "unrestricted "))
			continue
		}
		if len(fields) < 3 || fields[0] != "argument" {
			continue
		}
		call, level := fields[1], ""
		if strings.HasPrefix(fields[2], "level=") {
			level = fields[2]
		}
		if values[call] == nil {
			values[call] = map[string]map[string][]uint64{}
		}
		if values[call][level] == nil {
			values[call][level] = map[string][]uint64{}
		}
		for _, field := range fields[2:] {
			name, text, _ := strings.Cut(field, "=")
			number, err := strconv.ParseUint(text, 10, 32)
			if err != nil {
				return nil, nil, fmt.Errorf("the list holds the line %q", line)
			}
			values[call][level][name] = append(values[call][level][name], number)
		}
	}
	rules := map[string][]rule{}
	for call, levels := range values {
		for _, level := range slices.Sorted(maps.Keys(levels)) {
			generated := rule{}
			for name, numbers := range levels[level] {
				if slices.ContainsFunc(unrestricted[call], func(line string) bool { return strings.HasPrefix(line, call+" "+name+" ") }) {
					continue
				}
				slices.Sort(numbers)
				numbers = slices.Compact(numbers)
				// flags and prot are bit masks, whose values one number holds together. clone keeps each value.
				if slices.Contains([]string{"flags", "prot"}, name) && call != "clone" {
					var mask uint64
					for _, number := range numbers {
						mask |= number
					}
					numbers = []uint64{mask}
				}
				generated[name] = numbers
			}
			if len(generated) > 0 {
				rules[call] = append(rules[call], generated)
			}
		}
	}
	return rules, unrestricted, nil
}

// mergeArguments returns the allowed_arguments of a service that states the given ones, or nil where neither
// the file nor the generator limits a call. Of the calls that the generator limits, the file states the rules of
// those that it leaves partly unrestricted alone.
func mergeArguments(stated json.RawMessage, list string) (json.RawMessage, error) {
	generated, unrestricted, err := argumentRules(list)
	if err != nil {
		return nil, err
	}
	merged := map[string]any{}
	for call, rules := range generated {
		merged[call] = rules
	}
	var statedRules map[string]json.RawMessage
	if stated != nil {
		if err := json.Unmarshal(stated, &statedRules); err != nil {
			return nil, fmt.Errorf("allowed_arguments: %w", err)
		}
	}
	for call, rules := range statedRules {
		if _, limited := generated[call]; limited && unrestricted[call] == nil {
			return nil, fmt.Errorf("allowed_arguments of %s is both stated and generated", call)
		}
		merged[call] = rules
	}
	var unstated []string
	for _, call := range slices.Sorted(maps.Keys(unrestricted)) {
		if _, listed := statedRules[call]; !listed {
			for _, line := range unrestricted[call] {
				// The lines of this function are those of mmap's kernel-stated arguments (see docs/generator.md).
				if !strings.Contains(line, " in runtime.vgetrandomGetState ") {
					unstated = append(unstated, line)
				}
			}
		}
	}
	if len(unstated) > 0 {
		return nil, fmt.Errorf("the analysis leaves arguments unrestricted, so allowed_arguments states the rules of each of these calls:\n%s", strings.Join(unstated, "\n"))
	}
	if len(merged) == 0 {
		return nil, nil
	}
	return json.Marshal(merged)
}
