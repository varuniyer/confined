package main

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// skipDenyByDefault keeps the init from denying what a service leaves out. The tests of other settings set it,
// because their services state only what they test.
var skipDenyByDefault bool

// limitableSettings are the lists of a service that the word "any" lifts. Absent, each permits nothing, apart
// from destinations, which addDestinations decides.
var limitableSettings = []string{
	"allowed_system_calls", "connect_tcp_ports", "bind_tcp_ports", "connect_udp_ports", "bind_udp_ports",
	"allowed_sockets", "allowed_ioctls", "destinations",
}

// pathSettings are the path lists of a service, which only a step lifts with "any".
var pathSettings = []string{"read_paths", "write_paths", "execute_paths", "connect_unix_paths"}

// denyByDefault returns the configuration in the form that the rest of the init reads, where an absent list
// limits nothing: each service and run_command step gets an empty list for each one that it leaves out and loses
// each "any". An outside_domains service takes no list. A service states its memory_max.
func denyByDefault(content []byte) ([]byte, error) {
	var members map[string]jsontext.Value
	if err := jsonv2.Unmarshal(content, &members); err != nil {
		return nil, err
	}
	for _, kind := range []string{"steps", "services"} {
		if _, listed := members[kind]; !listed {
			continue
		}
		var tables []map[string]jsontext.Value
		if err := jsonv2.Unmarshal(members[kind], &tables); err != nil {
			return nil, err
		}
		for index, table := range tables {
			if _, stated := table["memory_max"]; kind == "services" && !stated {
				return nil, fmt.Errorf("%s: a service states its memory_max (\"max\" lifts the limit)", strings.Trim(string(table["name"]), `"`))
			}
			if kind == "steps" && table["run_command"] == nil || kind == "services" && string(table["outside_domains"]) == "true" {
				continue
			}
			if err := denyUnlisted(table, kind == "steps"); err != nil {
				return nil, fmt.Errorf("%s %d: %w", kind, index, err)
			}
		}
		var err error
		if members[kind], err = jsonv2.Marshal(tables); err != nil {
			return nil, err
		}
	}
	return jsonv2.Marshal(members)
}

// denyUnlisted rewrites one table's lists. A step without allowed_system_calls keeps the default filter, and one that
// states "any" for all four path settings takes no root of its own, so its mounts stay.
func denyUnlisted(table map[string]jsontext.Value, isStep bool) error {
	// The loop below removes a "destinations": "any", so the table is asked first.
	_, statesDestinations := table["destinations"]
	lifted := 0
	for _, name := range pathSettings {
		if isStep && string(table[name]) == `"any"` {
			lifted++
		}
	}
	if lifted != 0 && lifted != len(pathSettings) {
		return fmt.Errorf("a step states \"any\" for all of %v or for none", pathSettings)
	}
	for _, name := range slices.Concat(limitableSettings, pathSettings) {
		value, stated := table[name]
		switch {
		case !stated && name != "destinations" && !(isStep && name == "allowed_system_calls"):
			table[name] = jsontext.Value("[]")
		case string(value) == `"any"` && (slices.Contains(limitableSettings, name) || lifted > 0):
			delete(table, name)
		}
	}
	if statesDestinations {
		return nil
	}
	return addDestinations(table)
}

// addDestinations gives a service that leaves destinations out an empty list, apart from a service whose
// allowed_sockets already keep it from every address.
func addDestinations(table map[string]jsontext.Value) error {
	var listen []string
	sockets, limitsSockets := []string{}, false
	network := struct {
		ProxyPort *int `json:"proxy_port"`
	}{}
	private := false
	for name, target := range map[string]any{"listen": &listen, "allowed_sockets": &sockets, "private_network_namespace": &network} {
		value, stated := table[name]
		if !stated {
			continue
		}
		if err := jsonv2.Unmarshal(value, target); err != nil {
			return err
		}
		limitsSockets = limitsSockets || name == "allowed_sockets"
		private = private || name == "private_network_namespace"
	}
	// A passed UDP socket sends to any address from the machine's network.
	sendsOnPassedSocket := slices.ContainsFunc(listen, func(entry string) bool { return strings.HasPrefix(entry, "udp:") })
	destinations := []string{}
	if private && sendsOnPassedSocket && network.ProxyPort != nil {
		// The proxy listens on the loopback of the service's own namespace.
		destinations = []string{"tcp:loopback:" + strconv.Itoa(*network.ProxyPort)}
	} else if !sendsOnPassedSocket && (private || limitsSockets && !slices.ContainsFunc(sockets, func(kind string) bool {
		return slices.ContainsFunc(socketKinds, func(known socketKind) bool {
			return known.name == kind && (known.family == syscall.AF_INET || known.family == syscall.AF_INET6)
		})
	})) {
		return nil
	}
	var err error
	table["destinations"], err = jsonv2.Marshal(destinations)
	return err
}
