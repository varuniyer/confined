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
	unrestrictedOptions := map[string]bool{}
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
			if len(fields) == 3 {
				unrestrictedOptions[call+" "+level] = true
			}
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
		if slices.ContainsFunc(unrestricted[call], func(line string) bool { return strings.HasPrefix(line, call+" level ") }) {
			continue
		}
		for _, level := range slices.Sorted(maps.Keys(levels)) {
			generated := rule{}
			for name, numbers := range levels[level] {
				// An unrestricted argument stays unrestricted, apart from an optname, whose unrestricted
				// values leave unrestricted only the levels that they come with.
				if name != "optname" && slices.ContainsFunc(unrestricted[call], func(line string) bool { return strings.HasPrefix(line, call+" "+name+" ") }) ||
					name == "optname" && unrestrictedOptions[call+" "+level] {
					continue
				}
				slices.Sort(numbers)
				numbers = slices.Compact(numbers)
				// flags and prot are bit masks, whose values one number holds together.
				if slices.Contains([]string{"flags", "prot"}, name) {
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
// the file nor the generator limits a call, and a warning for each argument that stays unrestricted. The file can
// state the rules of a call that the generator leaves partly unrestricted, and no other call that it limits.
func mergeArguments(stated json.RawMessage, list string) (json.RawMessage, []string, error) {
	generated, unrestricted, err := argumentRules(list)
	if err != nil {
		return nil, nil, err
	}
	merged := map[string]any{}
	for call, rules := range generated {
		merged[call] = rules
	}
	var statedRules map[string]json.RawMessage
	if stated != nil {
		if err := json.Unmarshal(stated, &statedRules); err != nil {
			return nil, nil, fmt.Errorf("allowed_arguments: %w", err)
		}
	}
	for call, rules := range statedRules {
		if _, limited := generated[call]; limited && unrestricted[call] == nil {
			return nil, nil, fmt.Errorf("allowed_arguments of %s is both stated and generated", call)
		}
		merged[call] = rules
	}
	var warnings []string
	for _, call := range slices.Sorted(maps.Keys(unrestricted)) {
		if _, listed := statedRules[call]; !listed {
			for _, line := range unrestricted[call] {
				warnings = append(warnings, "unrestricted "+line)
			}
		}
	}
	if len(merged) == 0 {
		return nil, warnings, nil
	}
	encoded, err := json.Marshal(merged)
	return encoded, warnings, err
}
