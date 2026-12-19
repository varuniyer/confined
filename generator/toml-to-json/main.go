// The toml-to-json command merges TOML files into the one JSON configuration that the init reads, on
// standard output. The files' steps and services follow each other in argument order.
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/BurntSushi/toml"
)

func convert(paths []string) (map[string][]any, error) {
	merged := map[string][]any{"steps": {}, "services": {}}
	serviceFile := map[any]string{}
	for _, path := range paths {
		var file map[string]any
		if _, err := toml.DecodeFile(path, &file); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		for key, value := range file {
			// Each table of the list arrives as a map[string]any in a []map[string]any.
			tables, isList := value.([]map[string]any)
			if _, known := merged[key]; !known || !isList {
				return nil, fmt.Errorf("%s: %s is not a list of tables named steps or services", path, key)
			}
			for _, table := range tables {
				if name, named := table["name"]; key == "services" && named {
					if earlier, repeated := serviceFile[name]; repeated {
						return nil, fmt.Errorf("%s: service %v is already in %s", path, name, earlier)
					}
					serviceFile[name] = path
				}
				merged[key] = append(merged[key], table)
			}
		}
	}
	return merged, nil
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: toml-to-json <file.toml>...")
		os.Exit(2)
	}
	merged, err := convert(os.Args[1:])
	if err == nil {
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", " ")
		err = encoder.Encode(merged)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "toml-to-json:", err)
		os.Exit(1)
	}
}
