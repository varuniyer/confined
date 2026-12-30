package main

import (
	packetfilter "confined/init/packet-filter"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// The word resolvers stands for TCP and UDP port 53 of each nameserver of resolverFile.
const resolversEntry = "resolvers"

var resolverFile = "/etc/resolv.conf"

var resolverRefresh = 5 * time.Second

// specialPrefixes are the ranges that the word public leaves out. The outbound proxy, a command of its own,
// keeps an IPv4 list with other bounds for the names that it resolves.
var specialPrefixes = prefixes("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
	"192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
	"224.0.0.0/3", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20")

// Every public IPv6 address is a global unicast address.
var publicPrefixes = append(outside(netip.MustParsePrefix("0.0.0.0/0")), outside(netip.MustParsePrefix("2000::/3"))...)

func prefixes(texts ...string) (parsed []netip.Prefix) {
	for _, text := range texts {
		parsed = append(parsed, netip.MustParsePrefix(text))
	}
	return parsed
}

// outside returns prefixes that together hold the addresses of the prefix outside specialPrefixes.
func outside(prefix netip.Prefix) []netip.Prefix {
	overlapping := false
	for _, special := range specialPrefixes {
		if special.Bits() <= prefix.Bits() && special.Contains(prefix.Addr()) {
			return nil
		}
		overlapping = overlapping || special.Overlaps(prefix)
	}
	if !overlapping {
		return []netip.Prefix{prefix}
	}
	upper := prefix.Addr().AsSlice()
	upper[prefix.Bits()/8] |= 0x80 >> (prefix.Bits() % 8)
	upperAddress, _ := netip.AddrFromSlice(upper)
	return append(outside(netip.PrefixFrom(prefix.Addr(), prefix.Bits()+1)), outside(netip.PrefixFrom(upperAddress, prefix.Bits()+1))...)
}

// expandDestinations permits what each entry states: resolvers, or <protocol>:<addresses>:<port>, where the
// protocol is tcp or udp, the addresses are loopback, public, an IPv4 address or prefix, or an IPv6 one in
// brackets, and the port * stands for every port. The word resolvers stands for the resolvers.
func expandDestinations(entries []string, nameservers []netip.Addr) ([]packetfilter.Destination, error) {
	var destinations []packetfilter.Destination
	for _, entry := range entries {
		if entry == resolversEntry {
			for _, resolver := range nameservers {
				for _, protocol := range []uint8{syscall.IPPROTO_TCP, syscall.IPPROTO_UDP} {
					destinations = append(destinations, packetfilter.Destination{Protocol: protocol, Prefix: netip.PrefixFrom(resolver, resolver.BitLen()), Port: 53})
				}
			}
			continue
		}
		malformed := fmt.Errorf("the destination %q is other than resolvers, or tcp or udp, a colon, loopback, public, an IPv4 address or prefix, or an IPv6 one in brackets, a colon, and a port from 1 to 65535 or *", entry)
		name, rest, _ := strings.Cut(entry, ":")
		protocol, known := map[string]uint8{"tcp": syscall.IPPROTO_TCP, "udp": syscall.IPPROTO_UDP}[name]
		colon := strings.LastIndex(rest, ":")
		if !known || colon < 0 {
			return nil, malformed
		}
		addresses := rest[:colon]
		var port uint64
		text := rest[colon+1:]
		anyPort := text == "*"
		if !anyPort {
			var err error
			if port, err = strconv.ParseUint(text, 10, 16); err != nil || port == 0 {
				return nil, malformed
			}
		}
		var listed []netip.Prefix
		switch addresses {
		case "loopback":
			listed = prefixes("127.0.0.0/8", "::1/128")
		case "public":
			listed = publicPrefixes
		default:
			inner, bracketed := strings.CutPrefix(addresses, "[")
			if bracketed {
				inner, bracketed = strings.CutSuffix(inner, "]")
				if !bracketed {
					return nil, malformed
				}
			}
			prefix, err := netip.ParsePrefix(inner)
			if address, addressErr := netip.ParseAddr(inner); addressErr == nil && address.Zone() == "" {
				prefix, err = netip.PrefixFrom(address, address.BitLen()), nil
			}
			// An IPv4-mapped address is judged as its IPv4 address, so an entry states that one.
			if err != nil || prefix.Addr().Is6() != bracketed || prefix.Addr().Is4In6() {
				return nil, malformed
			}
			listed = []netip.Prefix{prefix.Masked()}
		}
		for _, prefix := range listed {
			destinations = append(destinations, packetfilter.Destination{Protocol: protocol, Prefix: prefix, Port: uint16(port), AnyPort: anyPort})
		}
	}
	return destinations, nil
}

// resolvers returns the address of each nameserver line of resolverFile, none while the file is absent.
func resolvers() ([]netip.Addr, error) {
	content, err := os.ReadFile(resolverFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var addresses []netip.Addr
	for line := range strings.Lines(string(content)) {
		if fields := strings.Fields(line); len(fields) > 1 && fields[0] == "nameserver" {
			if address, err := netip.ParseAddr(fields[1]); err == nil {
				addresses = append(addresses, address.WithZone("").Unmap())
			}
		}
	}
	return addresses, err
}

// keptDestinationCapabilities are those under which a process keeps within its destinations. With any other, it could
// move to another cgroup, rewrite its packets or routes, or remove the programs.
var keptDestinationCapabilities = []string{"CAP_IPC_LOCK", "CAP_NET_BIND_SERVICE", "CAP_SYS_NICE", "CAP_SYS_TIME"}

// destinationsRefusal returns why the init cannot enforce the service's destinations.
func (settings configuration) destinationsRefusal(configuredService service) error {
	if configuredService.Destinations == nil {
		return nil
	}
	if _, err := expandDestinations(*configuredService.Destinations, nil); err != nil {
		return err
	}
	if settings.DropPrivileges != nil {
		return fmt.Errorf("destinations needs an init that keeps its privileges, because the init holds the programs attached")
	}
	// User 0 writes the files of the cgroup tree, so it could leave its cgroup.
	if !configuredService.userAndGroup.named() {
		return fmt.Errorf("destinations needs a user_number and a group_number from 1 to %d", highestAccountNumber)
	}
	if configuredService.Capabilities != nil {
		for _, name := range *configuredService.Capabilities {
			if !slices.Contains(keptDestinationCapabilities, name) {
				return fmt.Errorf("destinations stands beside the capabilities %v alone, unlike %s", keptDestinationCapabilities, name)
			}
		}
	}
	// Raw, packet, and ICMP sockets send past the programs. A list keeps out raw and ICMP sockets, and a packet
	// socket takes CAP_NET_RAW, which the check above refuses, or a packet entry of listen.
	if configuredService.AllowedSockets == nil {
		return fmt.Errorf("destinations needs allowed_sockets, which keeps out the sockets that send past the programs")
	}
	if configuredService.holdsPacketSocket() {
		return fmt.Errorf("destinations stands beside no packet entry of listen, whose socket sends past the programs")
	}
	return nil
}

type limitedService struct {
	cgroupID    uint64
	entries     []string
	nameservers []netip.Addr
}

// attachedDestinations is nil until a configuration that states destinations attaches the programs, which
// precedes the first service. destinationsLock guards limitedServices.
var (
	attachedDestinations *packetfilter.DestinationFilter
	destinationsLock     sync.Mutex
	limitedServices      = map[string]limitedService{}
)

// attachDestinationFilter attaches the programs to the cgroup above each service's, where a service states
// destinations.
func attachDestinationFilter(settings configuration) error {
	if !slices.ContainsFunc(settings.Services, func(configuredService service) bool { return configuredService.Destinations != nil }) {
		return nil
	}
	filter, err := packetfilter.AttachDestinations(cgroupRoot)
	if err != nil {
		return fmt.Errorf("destinations: %w", err)
	}
	attachedDestinations = filter
	go func() {
		for range time.Tick(resolverRefresh) {
			if err := refreshResolvers(); err != nil {
				logLine("destinations", err.Error())
			}
		}
	}()
	return nil
}

// limit sets the programs' entries of one service. Its caller holds destinationsLock.
func limit(name string, limited limitedService) error {
	if slices.Contains(limited.entries, resolversEntry) {
		var err error
		if limited.nameservers, err = resolvers(); err != nil {
			return err
		}
	}
	destinations, err := expandDestinations(limited.entries, limited.nameservers)
	if err == nil {
		err = attachedDestinations.Set(name, limited.cgroupID, destinations)
	}
	if err == nil {
		limitedServices[name] = limited
	}
	return err
}

// limitDestinations makes the cgroup of a service that states destinations and limits it to them. It precedes
// every start, because a cgroup that was removed and made anew has another ID.
func limitDestinations(configuredService service, cgroup string) error {
	if configuredService.Destinations == nil {
		return nil
	}
	if attachedDestinations == nil {
		return fmt.Errorf("destinations: no program is attached")
	}
	id, err := makeCgroup(cgroup)
	if err != nil {
		return err
	}
	destinationsLock.Lock()
	defer destinationsLock.Unlock()
	return limit(configuredService.Name, limitedService{cgroupID: id, entries: *configuredService.Destinations})
}

// refreshResolvers sets anew the entries of each service whose resolvers changed.
func refreshResolvers() error {
	destinationsLock.Lock()
	defer destinationsLock.Unlock()
	current, err := resolvers()
	if err != nil {
		return err
	}
	for name, limited := range limitedServices {
		if slices.Contains(limited.entries, resolversEntry) && !slices.Equal(limited.nameservers, current) {
			err = errors.Join(err, limit(name, limited))
		}
	}
	return err
}
