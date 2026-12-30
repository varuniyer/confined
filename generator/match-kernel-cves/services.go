package main

import (
	jsonv2 "encoding/json/v2"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"confined/generator/systemcallnumbers"
)

// A list is a setting that holds entries or the word "any". Absent, it holds none, as the init reads it.
type list[T comparable] struct {
	any     bool
	entries []T
}

func (l *list[T]) UnmarshalJSON(content []byte) error {
	if string(content) == `"any"` {
		l.any = true
		return nil
	}
	return jsonv2.Unmarshal(content, &l.entries)
}

func (l list[T]) holds(entry T) bool { return l.any || slices.Contains(l.entries, entry) }

type service struct {
	Name           string   `json:"name"`
	OutsideDomains bool     `json:"outside_domains"`
	Listen         []string `json:"listen"`
	LimitedListen  []any    `json:"limited_listen"`
	Generate       *struct {
		Settings []string `json:"settings"`
	} `json:"generate"`
	AllowedSystemCalls *list[any]   `json:"allowed_system_calls"`
	AllowedSockets     list[string] `json:"allowed_sockets"`
	AllowedIoctls      list[uint32] `json:"allowed_ioctls"`
	Capabilities       list[string] `json:"capabilities"`
	Devices            []string     `json:"devices"`
	DisabledDefaults   []string     `json:"disabled_defaults"`
	ReadPaths          list[string] `json:"read_paths"`
	WritePaths         list[string] `json:"write_paths"`
	ExecutePaths       list[string] `json:"execute_paths"`
}

type mount struct {
	Target     string `json:"target"`
	Filesystem string `json:"filesystem"`
}

type configuration struct {
	Steps []struct {
		Mount     *mount `json:"mount"`
		Partition *mount `json:"partition"`
	} `json:"steps"`
	Services []service `json:"services"`
}

// readConfiguration returns the services and the file systems by their mount points. It leaves the refusal of
// an invalid configuration to the init.
func readConfiguration(content []byte) ([]service, map[string]string, error) {
	var settings configuration
	if err := jsonv2.Unmarshal(content, &settings); err != nil {
		return nil, nil, err
	}
	// Every machine mounts these two.
	filesystems := map[string]string{"/proc": "proc", "/sys": "sysfs"}
	for _, step := range settings.Steps {
		for _, mounted := range []*mount{step.Mount, step.Partition} {
			if mounted != nil {
				filesystems[filepath.Clean(mounted.Target)] = mounted.Filesystem
			}
		}
	}
	if len(settings.Services) == 0 {
		return nil, nil, fmt.Errorf("the configuration holds no services")
	}
	return settings.Services, filesystems, nil
}

// unknownSystemCalls reports whether the file leaves the service's list to generate-configuration.
func (s service) unknownSystemCalls() bool {
	return s.Generate != nil && slices.Contains(s.Generate.Settings, "allowed_system_calls")
}

// The default filter refuses these calls of the table's rows to a process without one of the capabilities. The
// generator is a module apart from init, whose main package it cannot import, so it states the calls itself.
var defaultRefusedCalls = map[string][]string{
	"bpf": {"CAP_BPF", "CAP_SYS_ADMIN"}, "perf_event_open": {"CAP_PERFMON", "CAP_SYS_ADMIN"},
	"userfaultfd": nil, "add_key": nil, "request_key": nil, "keyctl": nil,
}

func (s service) heldCapabilities(names []string) []string {
	var held []string
	for _, name := range names {
		if s.OutsideDomains || s.Capabilities.holds(name) {
			held = append(held, name)
		}
	}
	return held
}

func (s service) allowedCalls(architecture string, names []string) []string {
	var allowed []string
	for _, name := range names {
		number, known := systemcallnumbers.SystemCallNumbersByName[architecture][name]
		switch {
		case !known:
		case s.AllowedSystemCalls != nil && !s.AllowedSystemCalls.any && !s.OutsideDomains:
			// An entry is a name or a number, which decodes as a float64.
			if s.AllowedSystemCalls.holds(name) || s.AllowedSystemCalls.holds(float64(number)) {
				allowed = append(allowed, name)
			}
		// A service with no list and no "any" is refused every call by the init.
		case s.OutsideDomains || s.unknownSystemCalls() || s.AllowedSystemCalls != nil && s.AllowedSystemCalls.any:
			capabilities, refused := defaultRefusedCalls[name]
			if !refused || slices.Contains(s.DisabledDefaults, "system_call_filter") || len(s.heldCapabilities(capabilities)) > 0 {
				allowed = append(allowed, name)
			}
		}
	}
	return allowed
}

// socketSettings returns the settings that give the service one of the named sockets, and whether a packet entry
// of listen is among them, whose socket the init makes.
func (s service) socketSettings(architecture string, names []string) (settings []string, holdsPacketSocket bool) {
	for _, entry := range s.Listen {
		protocol, _, _ := strings.Cut(entry, ":")
		// The init listens on every address of both IP versions, and a packet entry is a packet:ipv4 socket.
		if protocol != "unix" && (slices.Contains(names, protocol+"4") || slices.Contains(names, protocol+"6")) ||
			protocol == "unix" && slices.Contains(names, "unix") || protocol == "packet" && slices.Contains(names, "packet:ipv4") {
			settings = append(settings, "listen "+entry)
			holdsPacketSocket = holdsPacketSocket || protocol == "packet"
		}
	}
	if len(s.LimitedListen) > 0 && slices.Contains(names, "tcp4") {
		settings = append(settings, "limited_listen")
	}
	if len(s.allowedCalls(architecture, []string{"socket"})) == 0 {
		return settings, holdsPacketSocket
	}
	any := s.AllowedSockets.any || s.OutsideDomains
	for _, name := range names {
		var held bool
		switch name {
		case "other", "vsock":
			// The default filter refuses AF_VSOCK under "any".
			held = any && (name == "other" || slices.Contains(s.DisabledDefaults, "system_call_filter"))
		case "alg":
			held = any && (s.OutsideDomains || slices.Contains(s.DisabledDefaults, "system_call_filter"))
		case "netlink:":
			held = any || slices.ContainsFunc(s.AllowedSockets.entries, func(entry string) bool { return strings.HasPrefix(entry, name) })
		default:
			family, _, _ := strings.Cut(name, ":")
			held = any || slices.Contains(s.AllowedSockets.entries, name) || family != name && slices.Contains(s.AllowedSockets.entries, family)
		}
		if held {
			setting := "allowed_sockets " + strings.TrimSuffix(name, ":")
			if any {
				setting = `allowed_sockets "any"`
			}
			if !slices.Contains(settings, setting) {
				settings = append(settings, setting)
			}
		}
	}
	return settings, holdsPacketSocket
}

func within(path, directory string) bool {
	return path == directory || strings.HasPrefix(path, strings.TrimSuffix(directory, "/")+"/")
}

func (s service) paths() []string {
	if s.OutsideDomains {
		return []string{"/"}
	}
	return slices.Concat(s.ReadPaths.entries, s.WritePaths.entries, s.ExecutePaths.entries)
}

// pathsOn returns the listed paths that hold files of the filesystem type: those on a mount of it, and those
// with such a mount below them.
func (s service) pathsOn(filesystem string, filesystems map[string]string) []string {
	var found []string
	for _, path := range s.paths() {
		containing, below := "", false
		for target, mounted := range filesystems {
			if within(path, target) && len(target) > len(containing) {
				containing = target
			}
			below = below || mounted == filesystem && within(target, path)
		}
		if below || filesystems[containing] == filesystem {
			found = append(found, path)
		}
	}
	return found
}

// devicesAt returns the entries of devices and of the path lists that start with prefix or that hold it.
func (s service) devicesAt(prefix string) []string {
	var found []string
	for _, path := range slices.Concat(s.Devices, s.paths()) {
		if strings.HasPrefix(path, prefix) || within(prefix, path) {
			found = append(found, path)
		}
	}
	return found
}

// reach, as in code that a service reaches, reports whether the service meets the access, and then each change to its settings that removes it. Each
// member of the access has a method or a condition that returns the settings which give it.
func (s service) reach(needed access, architecture string, filesystems map[string]string) ([]string, bool) {
	var removals []string
	require := func(found []string, removal func(string) string) bool {
		if len(found) == 0 {
			return false
		}
		removals = append(removals, removal(strings.Join(found, ", ")))
		return true
	}
	if needed.calls != nil && !require(s.allowedCalls(architecture, needed.calls), func(found string) string {
		if s.AllowedSystemCalls == nil || s.AllowedSystemCalls.any {
			return "state an allowed_system_calls list without " + found
		}
		return "remove " + found + " from allowed_system_calls"
	}) {
		return nil, false
	}
	sockets, holdsPacketSocket := s.socketSettings(architecture, needed.sockets)
	if needed.sockets != nil && !require(sockets, func(found string) string { return "remove " + found }) {
		return nil, false
	}
	// A packet entry of listen supplies the row's socket, so the row asks the service only for its listen entry.
	if needed.capabilities != nil && !holdsPacketSocket && !require(s.heldCapabilities(needed.capabilities), func(found string) string { return "remove " + found + " from capabilities" }) {
		return nil, false
	}
	if needed.filesystem != nil && !require(s.pathsOn(*needed.filesystem, filesystems), func(found string) string {
		return "remove the path lists' " + found
	}) {
		return nil, false
	}
	if needed.device != nil && !require(s.devicesAt(*needed.device), func(found string) string { return "remove " + found + " from devices and path lists" }) {
		return nil, false
	}
	if needed.ioctls != nil || needed.anyIoctl {
		var found []string
		if s.AllowedIoctls.any || s.OutsideDomains {
			found = []string{`"any"`}
		}
		for _, request := range s.AllowedIoctls.entries {
			if needed.anyIoctl || slices.Contains(needed.ioctls, request) {
				found = append(found, fmt.Sprint(request))
			}
		}
		if !require(found, func(found string) string { return "remove " + found + " from allowed_ioctls" }) {
			return nil, false
		}
	}
	return removals, true
}
