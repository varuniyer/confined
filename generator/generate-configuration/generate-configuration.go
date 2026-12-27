// The generate-configuration command prints the configuration in the file that its argument names, with the
// settings of each service's "generate" table derived from the program's source in place of the table. It runs
// go-system-calls, allowed-system-calls, and go-accesses from its own directory.
package main

import (
	"bytes"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// A generate table names the settings to derive and the program to derive them from: a main package's directory,
// or for the system calls alone a list that go-system-calls printed. Both paths are relative to the configuration's.
type generateTable struct {
	Settings             []string `json:"settings"`
	MainPackageDirectory *string  `json:"main_package_directory"`
	SystemCallListFile   *string  `json:"system_call_list_file"`
}

// These functions pass the number that their caller gives them to the kernel, and the analysis reads that
// number at each call of them.
var forwardingFunctions = []string{"runtime.runPerThreadSyscall", "syscall.RawSyscall", "syscall.RawSyscall6", "syscall.Syscall", "syscall.Syscall6"}

// A generator runs the commands in commandDirectory on the programs that lie under programDirectory.
type generator struct{ commandDirectory, programDirectory string }

func (g generator) run(directory, command string, arguments ...string) ([]byte, error) {
	process := exec.Command(filepath.Join(g.commandDirectory, command), arguments...)
	process.Dir = directory
	var errorOutput bytes.Buffer
	process.Stderr = &errorOutput
	output, err := process.Output()
	if err != nil {
		return nil, fmt.Errorf("%s: %w\n%s", command, err, errorOutput.Bytes())
	}
	return output, nil
}

// allowedSystemCalls derives the service's filter. It fails where the program makes a system call whose number
// the analysis lacks, because the filter would refuse that call.
func (g generator) allowedSystemCalls(table generateTable, programArguments []string) (any, error) {
	var listPath string
	if table.SystemCallListFile != nil {
		listPath = filepath.Join(g.programDirectory, *table.SystemCallListFile)
	} else {
		list, err := g.run(filepath.Join(g.programDirectory, *table.MainPackageDirectory), "go-system-calls", append([]string{"."}, programArguments...)...)
		if err != nil {
			return nil, err
		}
		file, err := os.CreateTemp("", "*.list")
		if err != nil {
			return nil, err
		}
		defer os.Remove(file.Name())
		listPath = file.Name()
		if _, err := file.Write(list); err != nil {
			return nil, err
		}
		if err := file.Close(); err != nil {
			return nil, err
		}
	}
	list, err := os.ReadFile(listPath)
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(list), "\n") {
		if function, unresolved := strings.CutPrefix(line, "unresolved system call in "); unresolved && !slices.Contains(forwardingFunctions, function) {
			return nil, fmt.Errorf("%s makes a system call whose number the analysis lacks", function)
		}
	}
	listPath, err = filepath.Abs(listPath)
	if err != nil {
		return nil, err
	}
	// The programs that this generator reads run on the architecture that the go command builds for.
	architecture := os.Getenv("GOARCH")
	if architecture == "" {
		architecture = runtime.GOARCH
	}
	encoded, err := g.run(g.programDirectory, "allowed-system-calls", architecture, listPath)
	if err != nil {
		return nil, err
	}
	var entry map[string]json.RawMessage
	err = json.Unmarshal(encoded, &entry)
	return entry["allowed_system_calls"], err
}

// capabilities derives the service's capabilities, which go-accesses states on its "confined.json" line.
func (g generator) capabilities(table generateTable) (any, error) {
	if table.MainPackageDirectory == nil {
		return nil, fmt.Errorf("capabilities take a main_package_directory")
	}
	rules, err := g.run(filepath.Join(g.programDirectory, *table.MainPackageDirectory), "go-accesses", ".")
	if err != nil {
		return nil, err
	}
	_, line, found := strings.Cut(string(rules), "; confined.json: ")
	if !found {
		return nil, fmt.Errorf("go-accesses printed no confined.json line")
	}
	var settings map[string]json.RawMessage
	err = json.Unmarshal([]byte(line), &settings)
	return settings["capabilities"], err
}

// generate replaces the service's generate table with the settings that it names. A setting that the service
// already states stops the run, so each setting comes from one place.
func (g generator) generate(service map[string]json.RawMessage) error {
	encoded, listed := service["generate"]
	if !listed {
		return nil
	}
	delete(service, "generate")
	var table generateTable
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&table); err != nil {
		return err
	}
	if len(table.Settings) == 0 || (table.MainPackageDirectory == nil) == (table.SystemCallListFile == nil) {
		return fmt.Errorf("a generate table holds settings and one of main_package_directory and system_call_list_file")
	}
	var command []string
	if err := json.Unmarshal(service["command"], &command); err != nil || len(command) == 0 {
		return fmt.Errorf("the service states no command")
	}
	for _, setting := range table.Settings {
		if _, stated := service[setting]; stated {
			return fmt.Errorf("%s is both stated and generated", setting)
		}
		var value any
		var err error
		switch setting {
		case "allowed_system_calls":
			value, err = g.allowedSystemCalls(table, command[1:])
		case "capabilities":
			value, err = g.capabilities(table)
		default:
			err = fmt.Errorf("the generator derives no setting named %s", setting)
		}
		if err != nil {
			return err
		}
		if service[setting], err = json.Marshal(value); err != nil {
			return err
		}
	}
	return nil
}

// configuration returns the configuration in the file with every generate table replaced. It passes every other
// member on as it is, for the init to accept or refuse, and fails on a repeated key, which printing would drop. It warns of services that need files of their own.
func (g generator) configuration(path string) ([]byte, []string, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var members map[string]json.RawMessage
	if err := jsonv2.Unmarshal(content, &members); err != nil {
		return nil, nil, err
	}
	var services []map[string]json.RawMessage
	if err := jsonv2.Unmarshal(members["services"], &services); err != nil {
		return nil, nil, fmt.Errorf("services: %w", err)
	}
	for _, service := range services {
		if err := g.generate(service); err != nil {
			return nil, nil, fmt.Errorf("the service %s: %w", service["name"], err)
		}
	}
	if members["services"], err = json.Marshal(services); err != nil {
		return nil, nil, err
	}
	// Every setting counts toward a service's confinement apart from those that say how the init runs it, so
	// a setting that the init gains counts too.
	var warnings []string
	first := map[string]int{}
	confinements := make([]string, len(services))
	for index, service := range services {
		var command []string
		if json.Unmarshal(service["command"], &command) != nil || len(command) == 0 {
			continue
		}
		confinement := maps.Clone(service)
		for _, setting := range []string{"arguments_file", "command", "environment", "every_seconds", "memory_max",
			"name", "restart", "tasks_max", "unlimited_log", "wait"} {
			delete(confinement, setting)
		}
		encoded, err := json.Marshal(confinement)
		if err != nil {
			return nil, nil, err
		}
		confinements[index] = string(encoded)
		sharer, shared := first[command[0]]
		if !shared {
			first[command[0]] = index
		} else if confinements[sharer] != confinements[index] {
			warnings = append(warnings, fmt.Sprintf("the services %s and %s are confined differently but both run %s, so give each a file of its own",
				services[sharer]["name"], service["name"], command[0]))
		}
	}
	encoded, err := json.MarshalIndent(members, "", "  ")
	return encoded, warnings, err
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: generate-configuration <configuration file>")
		os.Exit(2)
	}
	executable, err := os.Executable()
	var configuration []byte
	if err == nil {
		var warnings []string
		configuration, warnings, err = generator{filepath.Dir(executable), filepath.Dir(os.Args[1])}.configuration(os.Args[1])
		for _, warning := range warnings {
			fmt.Fprintln(os.Stderr, "generate-configuration: warning:", warning)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "generate-configuration:", err)
		os.Exit(1)
	}
	fmt.Println(string(configuration))
}
