// The confined command must run as PID 1, because it waits for every orphan and restarts the machine when
// a step of /etc/confined.json fails.
package main

import (
	"bytes"
	"cmp"
	"confined/init/log-copier"
	"confined/init/loopback"
	"confined/init/packet-filter"
	"confined/init/route-netlink"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

type filesystem struct {
	Target       string   `json:"target"`
	Filesystem   string   `json:"filesystem"`
	MountFlags   []string `json:"mount_flags"`
	MountOptions string   `json:"mount_options"`
}

type mountStep struct {
	Source string `json:"source"`
	filesystem
}

type partitionStep struct {
	PartitionTableName string `json:"partition_table_name"`
	filesystem
}

type switchRootStep struct {
	Target  string `json:"target"`
	NewInit string `json:"new_init"`
}

// A step sets exactly one of its actions. The capabilities and the confinement are those of a run_command. The
// init leaves the destinations of each step unlimited, so refusal rejects Destinations.
type step struct {
	Mount          *mountStep      `json:"mount"`
	Partition      *partitionStep  `json:"partition"`
	RunCommand     []string        `json:"run_command"`
	ExecuteAgain   bool            `json:"execute_again"`
	SwitchRoot     *switchRootStep `json:"switch_root"`
	TimeoutSeconds *int            `json:"timeout_seconds"`
	Capabilities   *[]string       `json:"capabilities"`
	Destinations   *[]string       `json:"destinations"`
	confinement
	defaultSettings
}

// systemCallList holds the numbers of the machine's architecture that allowed_system_calls lists, as numbers or names.
type systemCallList []int

func (list *systemCallList) UnmarshalJSON(content []byte) error {
	var entries []jsontext.Value
	if err := jsonv2.Unmarshal(content, &entries); err != nil {
		return err
	}
	// An empty list stays a list, which refusal refuses.
	numbers := make(systemCallList, len(entries))
	for index, entry := range entries {
		if entry.Kind() != '"' {
			if err := jsonv2.Unmarshal(entry, &numbers[index]); err != nil {
				return err
			}
			continue
		}
		var name string
		if err := jsonv2.Unmarshal(entry, &name); err != nil {
			return err
		}
		number, known := systemCallNumbersByName[name]
		if !known {
			return fmt.Errorf("unknown system call %q, which a number can state", name)
		}
		numbers[index] = number
	}
	*list = numbers
	return nil
}

// The launch image applies a confinement to itself before it becomes the service. System calls are numbers of the
// machine's architecture, and a port list permits TCP on those ports alone. A path list gives the process a root of
// those paths and the command, under a Landlock domain.
type confinement struct {
	AllowedSystemCalls *systemCallList `json:"allowed_system_calls"`
	ConnectTCPPorts    *[]int          `json:"connect_tcp_ports"`
	BindTCPPorts       *[]int          `json:"bind_tcp_ports"`
	ConnectUDPPorts    *[]int          `json:"connect_udp_ports"`
	BindUDPPorts       *[]int          `json:"bind_udp_ports"`
	ReadPaths          *[]string       `json:"read_paths"`
	WritePaths         *[]string       `json:"write_paths"`
	ExecutePaths       *[]string       `json:"execute_paths"`
	AllowedSockets     *[]string       `json:"allowed_sockets"`
	ConnectUnixPaths   *[]string       `json:"connect_unix_paths"`
	AllowedIoctls      *[]uint32       `json:"allowed_ioctls"`
	AllowedArguments   *argumentRules  `json:"allowed_arguments"`
}

// listsPaths reports whether the settings name a path list, which gives the process a root of its own.
func (settings confinement) listsPaths() bool {
	return settings.ReadPaths != nil || settings.WritePaths != nil || settings.ExecutePaths != nil
}

// userAndGroup names the user and the group that a process runs as.
type userAndGroup struct {
	UserNumber  *int `json:"user_number"`
	GroupNumber *int `json:"group_number"`
}

// highestAccountNumber is the highest user or group number that the kernel takes as written (see docs/service-user-and-group.md).
const highestAccountNumber = 4294967294

// named reports whether the user_number and group_number name both a user and a group from 1 to highestAccountNumber.
func (identity userAndGroup) named() bool {
	return identity.UserNumber != nil && identity.GroupNumber != nil && *identity.UserNumber > 0 && *identity.GroupNumber > 0 &&
		*identity.UserNumber <= highestAccountNumber && *identity.GroupNumber <= highestAccountNumber
}

// capabilityNames holds each capability at the index that is its number in the kernel.
var capabilityNames = []string{
	"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_FOWNER", "CAP_FSETID", "CAP_KILL", "CAP_SETGID",
	"CAP_SETUID", "CAP_SETPCAP", "CAP_LINUX_IMMUTABLE", "CAP_NET_BIND_SERVICE", "CAP_NET_BROADCAST", "CAP_NET_ADMIN",
	"CAP_NET_RAW", "CAP_IPC_LOCK", "CAP_IPC_OWNER", "CAP_SYS_MODULE", "CAP_SYS_RAWIO", "CAP_SYS_CHROOT",
	"CAP_SYS_PTRACE", "CAP_SYS_PACCT", "CAP_SYS_ADMIN", "CAP_SYS_BOOT", "CAP_SYS_NICE", "CAP_SYS_RESOURCE",
	"CAP_SYS_TIME", "CAP_SYS_TTY_CONFIG", "CAP_MKNOD", "CAP_LEASE", "CAP_AUDIT_WRITE", "CAP_AUDIT_CONTROL",
	"CAP_SETFCAP", "CAP_MAC_OVERRIDE", "CAP_MAC_ADMIN", "CAP_SYSLOG", "CAP_WAKE_ALARM", "CAP_BLOCK_SUSPEND",
	"CAP_AUDIT_READ", "CAP_PERFMON", "CAP_BPF", "CAP_CHECKPOINT_RESTORE",
}

// listedCapabilities returns one bit for the number of each listed capability.
func listedCapabilities(capabilities *[]string) (capabilityBits uint64) {
	if capabilities != nil {
		for _, name := range *capabilities {
			capabilityBits |= 1 << slices.Index(capabilityNames, name)
		}
	}
	return capabilityBits
}

// setsNoNewPrivileges reports whether the launch image sets no-new-privileges on a process with these
// settings. An exec without it enters the policy's SELinux domain. A step without lists or with CAP_SYS_ADMIN
// goes without it, because the kernel takes filters and Landlock domains from CAP_SYS_ADMIN without it.
func setsNoNewPrivileges(identity userAndGroup, capabilities *[]string, appliedConfinement confinement, joinsPrivateNetworkNamespace, outsideDomains bool) bool {
	return identity.UserNumber != nil || capabilities != nil && !outsideDomains || joinsPrivateNetworkNamespace ||
		appliedConfinement != (confinement{}) && !(outsideDomains && listedCapabilities(capabilities)&sysAdmin != 0)
}

// launchSettings is what the init passes to its launch image. OutsideDomains leaves out the Landlock scopes, as for a
// step, and OpensCommandAlone marks the subreaper. ForceExecutableMappingBlock applies executable_mapping_block to a
// command of any linkage that does not disable it, where without the field it holds for a static command alone.
type launchSettings struct {
	Cgroup *string `json:"cgroup"`
	userAndGroup
	Capabilities *[]string `json:"capabilities"`
	confinement
	NetworkNamespaceDescriptor  *int       `json:"network_namespace_descriptor"`
	NotificationDescriptor      *int       `json:"notification_descriptor"`
	OutsideDomains              bool       `json:"outside_domains"`
	ImageRoot                   *imageRoot `json:"image_root"`
	ForceExecutableMappingBlock bool       `json:"force_executable_mapping_block"`
	defaultSettings
	OpensCommandAlone bool    `json:"opens_command_alone"`
	SELinuxContext    *string `json:"selinux_context"`
	HoldsPacketSocket bool    `json:"holds_packet_socket"`
}

// The connection limiter holds the TCP socket at Address. The service gets a Unix socket in its place, or
// with ServiceAddress it binds that TCP address itself, inside its private network namespace.
type limitedListen struct {
	helperSettings
	Address              string   `json:"address"`
	ServiceAddress       *string  `json:"service_address"`
	Sources              []string `json:"sources"`
	ConnectionsPerMinute int      `json:"connections_per_minute"`
	OpenConnections      int      `json:"open_connections"`
	BlockSeconds         int      `json:"block_seconds"`
	ProxyProtocol        bool     `json:"proxy_protocol"`
}

// A service with a private network namespace runs in a network namespace that holds a loopback interface alone. An
// outbound proxy outside the namespace listens on ProxyPort of that loopback.
type privateNetworkNamespace struct {
	helperSettings
	ProxyPort    *int     `json:"proxy_port"`
	Destinations []string `json:"destinations"`
}

// A network namespace of network_namespaces holds a loopback interface and its listed interfaces.
type namedNetworkNamespace struct {
	Name       string               `json:"name"`
	Interfaces []namespaceInterface `json:"interfaces"`
}

type namespaceInterface struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

// The init restarts the machine when a started service runs under an SELinux context other than the one
// it names. It makes each owned directory and gives it to the service's user and group alone.
type service struct {
	Name             string            `json:"name"`
	Command          []string          `json:"command"`
	ArgumentsFile    *string           `json:"arguments_file"`
	Environment      []string          `json:"environment"`
	Listen           []string          `json:"listen"`
	LimitedListen    []limitedListen   `json:"limited_listen"`
	Wait             bool              `json:"wait"`
	Restart          bool              `json:"restart"`
	EverySeconds     *int              `json:"every_seconds"`
	MemoryMax        *string           `json:"memory_max"`
	TasksMax         *jsontext.Value   `json:"tasks_max"`
	CPUMax           *string           `json:"cpu_max"`
	OwnedDirectories []string          `json:"owned_directories"`
	IOMax            map[string]string `json:"io_max"`
	DiskMax          *string           `json:"disk_max"`
	Destinations     *[]string         `json:"destinations"`
	userAndGroup
	Capabilities *[]string `json:"capabilities"`
	confinement
	SELinuxContext          *string                  `json:"selinux_context"`
	PrivateNetworkNamespace *privateNetworkNamespace `json:"private_network_namespace"`
	NetworkNamespace        *string                  `json:"network_namespace"`
	OutsideDomains          bool                     `json:"outside_domains"`
	ImageRoot               *imageRoot               `json:"image_root"`
	defaultSettings
	UnlimitedLog bool `json:"unlimited_log"`
}

// inMachineNetwork reports whether the service runs in the machine's network, outside every network namespace of
// the configuration.
func (configuredService service) inMachineNetwork() bool {
	return configuredService.PrivateNetworkNamespace == nil && configuredService.NetworkNamespace == nil
}

// portListen is a tcp or udp entry of listen. Its namespace is nil for a socket of the machine's network.
type portListen struct {
	protocol  string
	namespace *string
	port      int
}

// parsePortListen returns the parts of the listen entry tcp:<port>, udp:<port>, tcp:<network namespace>:<port>, or
// udp:<network namespace>:<port>, whose port is from 1 to 65535.
func parsePortListen(entry string) (portListen, bool) {
	protocol, address, _ := strings.Cut(entry, ":")
	listened := portListen{protocol: protocol}
	if namespace, port, names := strings.Cut(address, ":"); names {
		listened.namespace, address = &namespace, port
	}
	port, err := strconv.ParseUint(address, 10, 16)
	listened.port = int(port)
	return listened, (protocol == "tcp" || protocol == "udp") && err == nil && port != 0
}

// The packet filter drops inbound packets to every port other than those that services listen on or bind and those
// that udp_ports lists, TCP segments to a port of tcp_sources from outside its sources, and packets to a restricted
// address from other services.
type packetFilter struct {
	TCPLimits           []tcpLimit          `json:"tcp_limits"`
	SYNsPerSecond       *int                `json:"syns_per_second"`
	SYNBurst            *int                `json:"syn_burst"`
	BlockSeconds        *int                `json:"block_seconds"`
	RestrictedAddresses []restrictedAddress `json:"restricted_addresses"`
	TCPSources          []tcpSourceList     `json:"tcp_sources"`
	UDPPorts            []int               `json:"udp_ports"`
}

type tcpLimit struct {
	Port            int `json:"port"`
	OpenConnections int `json:"open_connections"`
}

type tcpSourceList struct {
	Port    int            `json:"port"`
	Sources []netip.Prefix `json:"sources"`
}

type restrictedAddress struct {
	Address  netip.Addr `json:"address"`
	Services []string   `json:"services"`
}

// inboundPorts returns the TCP and UDP ports on which the services take traffic of the machine's network:
// those of listen, of limited_listen, and of the bind lists of each service in that network, and those of udp_ports.
func (settings configuration) inboundPorts() (tcp, udp []int) {
	for _, configuredService := range settings.Services {
		for _, entry := range configuredService.Listen {
			if listened, isPort := parsePortListen(entry); isPort && listened.namespace == nil {
				switch listened.protocol {
				case "tcp":
					tcp = append(tcp, listened.port)
				case "udp":
					udp = append(udp, listened.port)
				}
			}
		}
		for _, limitedListener := range configuredService.LimitedListen {
			address, _ := netip.ParseAddrPort(limitedListener.Address)
			tcp = append(tcp, int(address.Port()))
		}
		if !configuredService.inMachineNetwork() {
			continue
		}
		// Port 0 stands for an ephemeral port.
		for _, list := range []struct{ listed, ports *[]int }{{configuredService.BindTCPPorts, &tcp}, {configuredService.BindUDPPorts, &udp}} {
			if list.listed != nil {
				for _, port := range *list.listed {
					if port != 0 {
						*list.ports = append(*list.ports, port)
					}
				}
			}
		}
	}
	// A port of udp_ports belongs to a socket that the kernel holds, as that of a WireGuard interface.
	if settings.PacketFilter != nil {
		udp = append(udp, settings.PacketFilter.UDPPorts...)
	}
	slices.Sort(tcp)
	slices.Sort(udp)
	return slices.Compact(tcp), slices.Compact(udp)
}

func (settings configuration) packetFilterRefusal() error {
	filter := settings.PacketFilter
	if settings.DropPrivileges != nil {
		return fmt.Errorf("packet_filter needs an init that keeps its privileges, because the init holds the programs attached")
	}
	tcpPorts, _ := settings.inboundPorts()
	limited := map[int]bool{}
	for _, limit := range filter.TCPLimits {
		if !slices.Contains(tcpPorts, limit.Port) || limited[limit.Port] || limit.OpenConnections < 1 || limit.OpenConnections > math.MaxInt32 {
			return fmt.Errorf("packet_filter: each tcp_limits entry names a different port that a service listens on or lists as bound, and open_connections of 1 or more, unlike port %d with %d", limit.Port, limit.OpenConnections)
		}
		limited[limit.Port] = true
	}
	if (filter.BlockSeconds != nil) != (len(filter.TCPLimits) > 0) || filter.BlockSeconds != nil && *filter.BlockSeconds < 0 {
		return fmt.Errorf("packet_filter: block_seconds is 0 or more and stands together with tcp_limits")
	}
	if (filter.SYNsPerSecond == nil) != (filter.SYNBurst == nil) || filter.SYNsPerSecond != nil &&
		(len(filter.TCPLimits) == 0 || *filter.SYNsPerSecond < 1 || *filter.SYNsPerSecond > 1e9 || *filter.SYNBurst < 1 || *filter.SYNBurst > math.MaxInt32) {
		return fmt.Errorf("packet_filter: syns_per_second and syn_burst are each 1 or more and stand together with each other and tcp_limits")
	}
	listed := map[int]bool{}
	for _, list := range filter.TCPSources {
		if !slices.Contains(tcpPorts, list.Port) || listed[list.Port] || len(list.Sources) == 0 ||
			slices.ContainsFunc(list.Sources, func(prefix netip.Prefix) bool { return !prefix.Addr().Is4() }) {
			return fmt.Errorf("packet_filter: each tcp_sources entry names a different port that a service listens on or lists as bound, and one or more IPv4 prefixes, unlike port %d", list.Port)
		}
		listed[list.Port] = true
	}
	for index, port := range filter.UDPPorts {
		if port < 1 || port > 65535 || slices.Contains(filter.UDPPorts[:index], port) {
			return fmt.Errorf("packet_filter: each udp_ports entry is a different port from 1 to 65535, unlike %d", port)
		}
	}
	for _, restriction := range filter.RestrictedAddresses {
		if !restriction.Address.Is4() {
			return fmt.Errorf("packet_filter: the restricted address %q is other than an IPv4 address", restriction.Address)
		}
		for _, name := range restriction.Services {
			if !slices.ContainsFunc(settings.Services, func(configuredService service) bool {
				return configuredService.Name == name && configuredService.inMachineNetwork()
			}) {
				return fmt.Errorf("packet_filter: the restricted address %s names %q, which is no service in the machine's network", restriction.Address, name)
			}
		}
	}
	return nil
}

// attachPacketFilter attaches the filter to every interface but loopback.
func attachPacketFilter(settings configuration) (*packetfilter.Filter, error) {
	configured := settings.PacketFilter
	rules := packetfilter.Rules{}
	rules.TCPPorts, rules.UDPPorts = settings.inboundPorts()
	ephemeralPorts, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	if err == nil {
		_, err = fmt.Sscan(string(ephemeralPorts), &rules.LowestEphemeralPort, &rules.HighestEphemeralPort)
	}
	if err != nil {
		return nil, fmt.Errorf("the ephemeral ports: %w", err)
	}
	for _, limit := range configured.TCPLimits {
		rules.TCPLimits = append(rules.TCPLimits, packetfilter.TCPLimit(limit))
	}
	if configured.SYNsPerSecond != nil {
		rules.Rate = &packetfilter.Rate{PerSecond: *configured.SYNsPerSecond, Burst: *configured.SYNBurst}
	}
	if configured.BlockSeconds != nil {
		rules.BlockSeconds = *configured.BlockSeconds
	}
	for _, list := range configured.TCPSources {
		rules.TCPSources = append(rules.TCPSources, packetfilter.TCPSourceList(list))
	}
	for _, restriction := range configured.RestrictedAddresses {
		rules.RestrictedAddresses = append(rules.RestrictedAddresses, restriction.Address)
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var indexes []int
	for _, networkInterface := range interfaces {
		if networkInterface.Flags&net.FlagLoopback == 0 {
			indexes = append(indexes, networkInterface.Index)
		}
	}
	if len(indexes) == 0 {
		return nil, fmt.Errorf("the machine holds no network interface but loopback")
	}
	return packetfilter.Attach(rules, "/sys/fs/cgroup", indexes)
}

// The filter that the init attached, or nil without a packet_filter table. It is set before the first service.
var attachedFilter *packetfilter.Filter

// allowRestrictedAddresses makes the service's cgroup and allows it each restricted address that lists
// the service. It precedes every start, because a cgroup that was removed and made anew has another ID.
func allowRestrictedAddresses(name, cgroup string, addresses []netip.Addr) error {
	if attachedFilter == nil {
		return nil
	}
	if len(addresses) == 0 {
		return nil
	}
	id, err := makeCgroup(cgroup)
	if err != nil {
		return err
	}
	return attachedFilter.Allow(name, id, addresses)
}

// makeCgroup makes the cgroup where it is absent and returns its ID.
func makeCgroup(cgroup string) (uint64, error) {
	if err := os.MkdirAll(cgroup, 0o755); err != nil {
		return 0, err
	}
	return cgroupID(cgroup)
}

// allowedAddresses returns the restricted addresses of the packet_filter table that list the service.
func allowedAddresses(name string) []netip.Addr {
	var addresses []netip.Addr
	if loaded.PacketFilter != nil {
		for _, restriction := range loaded.PacketFilter.RestrictedAddresses {
			if slices.Contains(restriction.Services, name) {
				addresses = append(addresses, restriction.Address)
			}
		}
	}
	return addresses
}

// inUserNamespace reports whether the init runs inside a user namespace. The kernel gives the first one the
// inode number 0xeffffffd, whatever numbers another one maps.
func inUserNamespace() bool {
	namespace, err := os.Readlink("/proc/self/ns/user")
	return err == nil && namespace != "user:[4026531837]"
}

// blockMetadata makes the cgroup and drops its packets to each metadata address outside allowed. Inside a
// user namespace, whose kernel refuses the program, it leaves the block to the machine around it.
func blockMetadata(cgroup string, allowed []netip.Addr) (bool, error) {
	if inUserNamespace() {
		return false, nil
	}
	var blocked []netip.Addr
	for _, address := range metadataAddresses {
		if !slices.Contains(allowed, address) {
			blocked = append(blocked, address)
		}
	}
	if err := os.MkdirAll(cgroup, 0o755); err != nil {
		return false, err
	}
	if err := packetfilter.Deny(cgroup, blocked); err != nil {
		return false, fmt.Errorf("metadata block: %w", err)
	}
	return true, nil
}

// cgroupRoot is the cgroup above each service's. A run without PID 1 takes it from its argument.
var cgroupRoot = "/sys/fs/cgroup"

func serviceCgroup(name string) string {
	return cgroupRoot + "/" + name
}

// A cgroup's ID is the inode number of its directory.
func cgroupID(directory string) (uint64, error) {
	var status syscall.Stat_t
	err := syscall.Stat(directory, &status)
	return status.Ino, err
}

// logDrops logs each reason for which the filter dropped packets since the last line about it.
func logDrops(filter *packetfilter.Filter, services []service) {
	logged := map[string]uint64{}
	// The pause between two reads of the filter's counts bounds the lines that drops put on the console.
	for range time.Tick(time.Minute) {
		drops, err := filter.Drops()
		if err != nil {
			logLine("packet filter", err.Error())
			return
		}
		for _, drop := range drops {
			if drop.Count == logged[drop.Reason] {
				continue
			}
			sender := ""
			for _, configuredService := range services {
				if drop.CgroupID == nil {
					break
				}
				if id, err := cgroupID(serviceCgroup(configuredService.Name)); err == nil && id == *drop.CgroupID {
					sender = " from the service " + configuredService.Name
				}
			}
			last := drop.Address.String()
			if drop.Port != nil {
				last = fmt.Sprintf("%s and port %d", last, *drop.Port)
			}
			logLine("packet filter", fmt.Sprintf("dropped %d %s, the last%s with address %s", drop.Count-logged[drop.Reason], drop.Reason, sender, last))
			logged[drop.Reason] = drop.Count
		}
	}
}

// A kernelSetting is a sysctl and the value that the init writes to it. With highestAccepted, the value
// is the highest number that the init tries, and it goes down by one to 0 while the kernel answers that
// the number is invalid.
type kernelSetting struct {
	name, value     string
	highestAccepted bool
}

// A kernel built without the option lacks the sysctl.
var kernelBuildOption = map[string]string{
	"kernel.core_pattern":                       "CONFIG_COREDUMP",
	"kernel.perf_event_paranoid":                "CONFIG_PERF_EVENTS",
	"kernel.kexec_load_disabled":                "CONFIG_KEXEC_CORE",
	"kernel.sysrq":                              "CONFIG_MAGIC_SYSRQ",
	"kernel.unprivileged_bpf_disabled":          "CONFIG_BPF_SYSCALL",
	"kernel.yama.ptrace_scope":                  "CONFIG_SECURITY_YAMA",
	"kernel.io_uring_disabled":                  "CONFIG_IO_URING",
	"user.max_user_namespaces":                  "CONFIG_USER_NS",
	"dev.tty.ldisc_autoload":                    "CONFIG_TTY",
	"dev.tty.legacy_tiocsti":                    "CONFIG_TTY",
	"vm.unprivileged_userfaultfd":               "CONFIG_USERFAULTFD",
	"vm.mmap_rnd_bits":                          "CONFIG_HAVE_ARCH_MMAP_RND_BITS",
	"vm.memfd_noexec":                           "CONFIG_MEMFD_CREATE",
	"net.core.bpf_jit_harden":                   "CONFIG_BPF_JIT",
	"net.mptcp.enabled":                         "CONFIG_MPTCP",
	"net.ipv6.conf.all.accept_redirects":        "CONFIG_IPV6",
	"net.ipv6.conf.default.accept_redirects":    "CONFIG_IPV6",
	"net.ipv6.conf.all.accept_source_route":     "CONFIG_IPV6",
	"net.ipv6.conf.default.accept_source_route": "CONFIG_IPV6",
	"kernel.modules_disabled":                   "CONFIG_MODULES",
	"kernel.modprobe":                           "CONFIG_MODULES",
}

// Under a pattern that names a file, the kernel skips the core dump of a process whose core limit is 0.
// Under one that names a command, the kernel starts that command as user 0 whatever the limit is.
var corePattern = kernelSetting{name: "kernel.core_pattern", value: "core"}

var kernelSettings = []kernelSetting{
	corePattern,
	{name: "fs.protected_symlinks", value: "1"},
	{name: "fs.protected_hardlinks", value: "1"},
	{name: "fs.protected_fifos", value: "2"},
	{name: "fs.protected_regular", value: "2"},
	{name: "fs.suid_dumpable", value: "0"},
	{name: "kernel.kptr_restrict", value: "2"},
	{name: "kernel.dmesg_restrict", value: "1"},
	{name: "kernel.perf_event_paranoid", value: "3"},
	{name: "kernel.kexec_load_disabled", value: "1"},
	{name: "kernel.sysrq", value: "0"},
	{name: "kernel.unprivileged_bpf_disabled", value: "1"},
	{name: "kernel.yama.ptrace_scope", value: "2"},
	{name: "kernel.io_uring_disabled", value: "2"},
	{name: "user.max_user_namespaces", value: "0"},
	{name: "dev.tty.ldisc_autoload", value: "0"},
	{name: "dev.tty.legacy_tiocsti", value: "0"},
	{name: "vm.unprivileged_userfaultfd", value: "0"},
	{name: "vm.mmap_rnd_bits", value: "33", highestAccepted: true},
	// Under 2, memfd_create refuses MFD_EXEC, and no memory file can be executed.
	{name: "vm.memfd_noexec", value: "2"},
	{name: "net.core.bpf_jit_harden", value: "2"},
	{name: "net.mptcp.enabled", value: "0"},
	// A write that changes ip_forward resets the other settings of net.ipv4.conf, so it comes ahead of them.
	{name: "net.ipv4.ip_forward", value: "0"},
	{name: "net.ipv4.tcp_rfc1337", value: "1"},
	{name: "net.ipv4.conf.all.accept_redirects", value: "0"},
	{name: "net.ipv4.conf.default.accept_redirects", value: "0"},
	{name: "net.ipv4.conf.all.send_redirects", value: "0"},
	{name: "net.ipv4.conf.default.send_redirects", value: "0"},
	{name: "net.ipv4.conf.all.accept_source_route", value: "0"},
	{name: "net.ipv4.conf.default.accept_source_route", value: "0"},
	{name: "net.ipv6.conf.all.accept_redirects", value: "0"},
	{name: "net.ipv6.conf.default.accept_redirects", value: "0"},
	{name: "net.ipv6.conf.all.accept_source_route", value: "0"},
	{name: "net.ipv6.conf.default.accept_source_route", value: "0"},
}

// writeKernelSettings writes each setting under /proc/sys. It logs and passes over a setting that the
// kernel's build left out, and one that the kernel keeps from an init inside a user namespace, which
// the machine around a container sets.
func writeKernelSettings(settings []kernelSetting) error {
	skippedSettingCount := 0
	for _, setting := range settings {
		var err error
		for value := setting.value; ; {
			var file *os.File
			if file, err = os.OpenFile("/proc/sys/"+strings.ReplaceAll(setting.name, ".", "/"), os.O_WRONLY|os.O_TRUNC, 0); err == nil {
				// The kernel takes a write without a byte as none, so a line end states the empty value.
				_, err = file.WriteString(cmp.Or(value, "\n"))
				file.Close()
			}
			parsedValue, _ := strconv.Atoi(value)
			if !setting.highestAccepted || !errors.Is(err, syscall.EINVAL) || parsedValue == 0 {
				break
			}
			value = strconv.Itoa(parsedValue - 1)
		}
		buildOption, dependsOnBuild := kernelBuildOption[setting.name]
		switch {
		case err == nil:
		case os.IsNotExist(err) && dependsOnBuild:
			// A step with CAP_SYS_ADMIN can cover /proc/sys, where the file of a kernel that loads modules is absent too.
			// A kernel without CONFIG_MODULES answers init_module with "Function not implemented", and the call
			// passes no module, so the kernel loads nothing.
			if buildOption == "CONFIG_MODULES" {
				if _, _, errno := syscall.Syscall(syscall.SYS_INIT_MODULE, 0, 0, 0); errno != syscall.ENOSYS {
					return fmt.Errorf("%s is absent, and the kernel loads modules", setting.name)
				}
			}
			logLine("kernel settings", fmt.Sprintf("passed over %s, which is absent, as in a kernel without %s", setting.name, buildOption))
		case inUserNamespace() && (errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EROFS)):
			skippedSettingCount++
		default:
			return fmt.Errorf("writing %s to %s: %w", setting.value, setting.name, err)
		}
	}
	if skippedSettingCount > 0 {
		logLine("kernel settings", fmt.Sprintf("passed over %d of %d, which the kernel keeps from a user namespace", skippedSettingCount, len(settings)))
	}
	return nil
}

// Each process outside a service or a helper runs in this cgroup, so the cgroup above holds none.
const initCgroup = "/sys/fs/cgroup/init"

// The kernel kills every process of a cgroup whose cgroup.kill receives 1.
func killCgroup(cgroup string) error {
	return os.WriteFile(cgroup+"/cgroup.kill", []byte("1"), 0)
}

// removeCgroup removes the cgroup, for up to a second while its killed processes end.
func removeCgroup(cgroup string) {
	for deadline := time.Now().Add(time.Second); os.Remove(cgroup) != nil && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
}

// endRun kills the processes that a run left in the cgroup and removes the cgroup, which the next start makes anew.
func endRun(cgroup string) {
	killCgroup(cgroup)
	removeCgroup(cgroup)
}

func releaseInReverse(releases []func()) {
	for _, release := range slices.Backward(releases) {
		release()
	}
}

// enableControllers moves the processes into the init cgroup below cgroup, because a cgroup with processes of its
// own enables no controller, and enables the memory, pids, cpu, and, for an io_max, io controllers below cgroup.
// The init cgroup takes the metadata block for the sockets that the init makes and a service sends on.
func enableControllers(cgroup string, processes []string) error {
	leaf := cgroup + "/" + filepath.Base(initCgroup)
	if err := os.MkdirAll(leaf, 0o755); err != nil {
		return err
	}
	for _, process := range processes {
		os.WriteFile(leaf+"/cgroup.procs", []byte(process), 0)
	}
	controllers := "+memory +pids +cpu"
	// Only a configuration with an io_max needs the controller, which a delegated cgroup may lack.
	if slices.ContainsFunc(loaded.Services, func(configuredService service) bool { return len(configuredService.IOMax) > 0 }) {
		controllers += " +io"
	}
	if err := os.WriteFile(cgroup+"/cgroup.subtree_control", []byte(controllers), 0); err != nil {
		return err
	}
	_, err := blockMetadata(leaf, nil)
	return err
}

// The init runs as user 0. A launch image of another user comes from a test or a run of the binary by
// hand, and it lacks the privilege to make a mount namespace and to change its groups and capabilities.
var privileged = os.Geteuid() == 0

// The processes of every run_command step run in the cgroup of this name, where cgroup2 is mounted.
const stepCgroupName = "steps"

// A helper's cgroup carries its service's name and one of these endings, the limiter's with its table's index.
const limiterCgroupEnding, proxyCgroupEnding = "-limiter-", "-proxy"

// dropPrivileges holds the user, the group, and the confinement under which the subreaper command runs. The
// subreaper ends, and PID 1 with it, when a helper or a service with Restart ends.
type dropPrivileges struct {
	userAndGroup
	confinement
}

func (configuredStep step) actions() []string {
	var set []string
	for _, action := range []struct {
		name string
		set  bool
	}{{"mount", configuredStep.Mount != nil}, {"partition", configuredStep.Partition != nil}, {"run_command", len(configuredStep.RunCommand) > 0}, {"execute_again", configuredStep.ExecuteAgain}, {"switch_root", configuredStep.SwitchRoot != nil}} {
		if action.set {
			set = append(set, action.name)
		}
	}
	return set
}

type configuration struct {
	Steps             []step                  `json:"steps"`
	Services          []service               `json:"services"`
	DropPrivileges    *dropPrivileges         `json:"drop_privileges"`
	PacketFilter      *packetFilter           `json:"packet_filter"`
	NetworkNamespaces []namedNetworkNamespace `json:"network_namespaces"`
}

var loaded configuration

var namePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// refusal returns the reason for which the init refuses the configuration, or nil for one that it accepts.
func (settings configuration) refusal() error {
	for index, configuredStep := range settings.Steps {
		if set := configuredStep.actions(); len(set) != 1 {
			return fmt.Errorf("step %d sets the actions %v, and a step sets exactly one", index, set)
		}
		if configuredStep.TimeoutSeconds != nil && *configuredStep.TimeoutSeconds < 1 {
			return fmt.Errorf("step %d: timeout_seconds is 1 or more", index)
		}
		if len(configuredStep.RunCommand) == 0 && (configuredStep.Capabilities != nil || configuredStep.Devices != nil || configuredStep.DisabledDefaults != nil ||
			configuredStep.confinement != (confinement{})) {
			return fmt.Errorf("step %d: capabilities, devices, disabled_defaults, and the lists of a confinement stand with a run_command", index)
		}
		if configuredStep.Destinations != nil {
			return fmt.Errorf("step %d: the init leaves the destinations of each step unlimited, so a step with internet sockets states \"destinations\": \"any\"", index)
		}
		if err := errors.Join(capabilitiesRefusal(configuredStep.Capabilities), configuredStep.defaultSettings.refusal()); err != nil {
			return fmt.Errorf("step %d: %w", index, err)
		}
		var flags []string
		if configuredStep.Mount != nil {
			flags = configuredStep.Mount.MountFlags
		}
		if configuredStep.Partition != nil {
			flags = configuredStep.Partition.MountFlags
		}
		for _, flag := range flags {
			if _, known := mountFlags[flag]; !known {
				return fmt.Errorf("step %d: unknown mount flag %q", index, flag)
			}
		}
	}
	if dropPrivilegesSettings := settings.DropPrivileges; dropPrivilegesSettings != nil && !dropPrivilegesSettings.userAndGroup.named() {
		return fmt.Errorf("drop_privileges needs a user_number and a group_number from 1 to %d", highestAccountNumber)
	}
	if dropPrivilegesSettings := settings.DropPrivileges; dropPrivilegesSettings != nil && (dropPrivilegesSettings.ConnectTCPPorts != nil || dropPrivilegesSettings.BindTCPPorts != nil ||
		dropPrivilegesSettings.ConnectUDPPorts != nil || dropPrivilegesSettings.BindUDPPorts != nil) {
		return fmt.Errorf("drop_privileges: the table holds a port list, and the subreaper runs under empty ones")
	}
	if dropPrivilegesSettings := settings.DropPrivileges; dropPrivilegesSettings != nil && (dropPrivilegesSettings.ReadPaths != nil || dropPrivilegesSettings.WritePaths != nil || dropPrivilegesSettings.ExecutePaths != nil) {
		return fmt.Errorf("drop_privileges: the table holds a path list, and the subreaper reaches its own file alone")
	}
	if dropPrivilegesSettings := settings.DropPrivileges; dropPrivilegesSettings != nil && dropPrivilegesSettings.AllowedSockets != nil {
		return fmt.Errorf("drop_privileges: the table holds allowed_sockets, and the subreaper makes no socket")
	}
	if dropPrivilegesSettings := settings.DropPrivileges; dropPrivilegesSettings != nil && (dropPrivilegesSettings.ConnectUnixPaths != nil || dropPrivilegesSettings.AllowedIoctls != nil) {
		return fmt.Errorf("drop_privileges: the table holds connect_unix_paths or allowed_ioctls, and the sockets and ioctls of the subreaper are those of its own program")
	}
	if dropPrivilegesSettings := settings.DropPrivileges; dropPrivilegesSettings != nil && dropPrivilegesSettings.AllowedArguments != nil {
		return fmt.Errorf("drop_privileges: the table holds allowed_arguments, and the subreaper takes no argument rules")
	}
	// users names the holder of each user_number that is taken. The services join it after their own loop,
	// because two services can share a user, and each helper joins it at its own check.
	users, serviceUsers := map[int]string{}, map[int]string{}
	if settings.DropPrivileges != nil {
		users[*settings.DropPrivileges.UserNumber] = "the subreaper"
	}
	type namedConfinement struct {
		name string
		confinement
	}
	var confinements []namedConfinement
	if settings.DropPrivileges != nil {
		confinements = append(confinements, namedConfinement{"drop_privileges", settings.DropPrivileges.confinement})
	}
	for index, configuredStep := range settings.Steps {
		confinements = append(confinements, namedConfinement{"step " + strconv.Itoa(index), configuredStep.confinement})
	}
	for _, configuredService := range settings.Services {
		confinements = append(confinements, namedConfinement{configuredService.Name, configuredService.confinement})
		for _, limitedListener := range configuredService.LimitedListen {
			confinements = append(confinements, namedConfinement{configuredService.Name + ": the limited_listen table of " + limitedListener.Address, limitedListener.statedSettings().confinement})
		}
		if configuredService.PrivateNetworkNamespace != nil {
			confinements = append(confinements, namedConfinement{configuredService.Name + ": private_network_namespace", configuredService.PrivateNetworkNamespace.statedSettings().confinement})
		}
	}
	for _, confinementEntry := range confinements {
		// A filter of execve alone answers the write and the exit of its process with an error.
		if confinementEntry.AllowedSystemCalls != nil && len(*confinementEntry.AllowedSystemCalls) == 0 {
			return fmt.Errorf("%s: allowed_system_calls needs one number or more, and a service states \"any\" to lift the limit", confinementEntry.name)
		}
		if confinementEntry.AllowedSystemCalls != nil {
			for _, systemCallNumber := range *confinementEntry.AllowedSystemCalls {
				// The filter compares 32 bits, in which a number past them equals another call's.
				if systemCallNumber < 0 || systemCallNumber > math.MaxInt32 {
					return fmt.Errorf("%s: the system call number %d is outside 0 to %d", confinementEntry.name, systemCallNumber, math.MaxInt32)
				}
			}
		}
		if confinementEntry.AllowedArguments != nil {
			if err := confinementEntry.AllowedArguments.refusal(); err != nil {
				return fmt.Errorf("%s: %w", confinementEntry.name, err)
			}
		}
		if confinementEntry.AllowedSockets != nil {
			for _, name := range *confinementEntry.AllowedSockets {
				if !slices.ContainsFunc(socketKinds, func(kind socketKind) bool { return kind.name == name }) {
					return fmt.Errorf("%s: unknown socket %q", confinementEntry.name, name)
				}
			}
		}
		// PID 1 answers each listen of such a process, which only an init that keeps its privileges can do.
		if settings.DropPrivileges != nil && notifiesListens(confinementEntry.confinement) {
			return fmt.Errorf("%s: a bind_tcp_ports list that names ports without port 0 needs an init that keeps its privileges", confinementEntry.name)
		}
		for _, list := range []*[]string{confinementEntry.ReadPaths, confinementEntry.WritePaths, confinementEntry.ExecutePaths, confinementEntry.ConnectUnixPaths} {
			if list != nil {
				for _, path := range *list {
					if !filepath.IsAbs(path) {
						return fmt.Errorf("%s: the path %q is other than an absolute path", confinementEntry.name, path)
					}
				}
			}
		}
		var ports []int
		for _, list := range []*[]int{confinementEntry.ConnectTCPPorts, confinementEntry.BindTCPPorts, confinementEntry.ConnectUDPPorts, confinementEntry.BindUDPPorts} {
			if list != nil {
				ports = append(ports, *list...)
			}
		}
		for _, port := range ports {
			if port < 0 || port > 65535 {
				return fmt.Errorf("%s: the port %d is outside 0 to 65535", confinementEntry.name, port)
			}
		}
	}
	namespaceNames := map[string]bool{}
	for index, namespace := range settings.NetworkNamespaces {
		if !namePattern.MatchString(namespace.Name) || namespaceNames[namespace.Name] {
			return fmt.Errorf("network namespace %d: a name starts with a letter or a digit, goes on with letters, digits, '.', '_', and '-', and differs from each earlier name, unlike %q", index, namespace.Name)
		}
		namespaceNames[namespace.Name] = true
		// The kernel keeps 15 bytes of an interface's name, and lo is the loopback interface of the namespace.
		interfaceNames := map[string]bool{"lo": true}
		for _, networkInterface := range namespace.Interfaces {
			if !regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$`).MatchString(networkInterface.Name) || interfaceNames[networkInterface.Name] || networkInterface.Type == "" {
				return fmt.Errorf("network namespace %s: an interface has a type and a name of 1 to 15 letters, digits, '.', '_', and '-' that starts with a letter or a digit and differs from lo and each earlier name, unlike %q of type %q", namespace.Name, networkInterface.Name, networkInterface.Type)
			}
			interfaceNames[networkInterface.Name] = true
		}
	}
	names := map[string]bool{}
	listened := map[string]bool{}
	for index, configuredService := range settings.Services {
		if !namePattern.MatchString(configuredService.Name) {
			return fmt.Errorf("service %d: a name starts with a letter or a digit and goes on with letters, digits, '.', '_', and '-', unlike %q", index, configuredService.Name)
		}
		if configuredService.Name == stepCgroupName {
			return fmt.Errorf("service %d: the name %s is the cgroup of the steps", index, configuredService.Name)
		}
		if names[configuredService.Name] {
			return fmt.Errorf("service %d: the name %s belongs to an earlier service", index, configuredService.Name)
		}
		if configuredService.Name == filepath.Base(initCgroup) {
			return fmt.Errorf("service %d: the name %s is the cgroup of the init", index, configuredService.Name)
		}
		names[configuredService.Name] = true
		if len(configuredService.Command) == 0 {
			return fmt.Errorf("%s: a service needs a command", configuredService.Name)
		}
		if root := configuredService.ImageRoot; root != nil {
			if err := root.refusal(); err != nil {
				return fmt.Errorf("%s: %w", configuredService.Name, err)
			}
		}
		if configuredService.ArgumentsFile != nil && !filepath.IsAbs(*configuredService.ArgumentsFile) {
			return fmt.Errorf("%s: the arguments_file %q is other than an absolute path", configuredService.Name, *configuredService.ArgumentsFile)
		}
		if err := errors.Join(capabilitiesRefusal(configuredService.Capabilities), configuredService.defaultSettings.refusal()); err != nil {
			return fmt.Errorf("%s: %w", configuredService.Name, err)
		}
		if err := settings.destinationsRefusal(configuredService); err != nil {
			return fmt.Errorf("%s: %w (\"destinations\": \"any\" lifts the limit)", configuredService.Name, err)
		}
		if configuredService.ImageRoot != nil && (configuredService.disabled(protectedPathsDefault) || configuredService.disabled(privateDevicesDefault)) {
			return fmt.Errorf("%s: an image_root always holds its own /proc, /sys, and /dev", configuredService.Name)
		}
		if configuredService.MemoryMax != nil && !byteLimit.MatchString(*configuredService.MemoryMax) {
			return fmt.Errorf("%s: memory_max holds max or a number of bytes with at most one suffix of K, M, G, T, P, and E, unlike %q", configuredService.Name, *configuredService.MemoryMax)
		}
		if configuredService.TasksMax != nil && !regexp.MustCompile(`^("max"|[1-9][0-9]*)$`).Match(*configuredService.TasksMax) {
			return fmt.Errorf("%s: tasks_max is \"max\" or a number of 1 or more", configuredService.Name)
		}
		if err := resourceLimitsRefusal(configuredService); err != nil {
			return fmt.Errorf("%s: %w", configuredService.Name, err)
		}
		for _, entry := range configuredService.Listen {
			protocol, address, _ := strings.Cut(entry, ":")
			port, isPort := parsePortListen(entry)
			// The kernel's address of a Unix socket holds a path of at most 107 bytes and the byte 0 after it.
			isPath := protocol == "unix" && filepath.IsAbs(address) && filepath.Clean(address) == address && address != "/" && len(address) <= 107 && !strings.Contains(address, "\x00")
			// Each packet entry makes a socket of its own, so two can name one port.
			if _, isPacket := packetListenPort(entry); isPacket {
				continue
			}
			if !isPath && (!isPort || port.namespace != nil && !namespaceNames[*port.namespace]) {
				return fmt.Errorf("%s: the listen entry %q is other than tcp:<port>, udp:<port>, or packet:ipv4:udp:<port> with a port from 1 to 65535, tcp:<network namespace>:<port> or udp:<network namespace>:<port> with a name of network_namespaces, or unix:<path> with an absolute path of at most 107 bytes without '.', '..', and a doubled or last slash", configuredService.Name, entry)
			}
			if isPath && strings.HasPrefix(address, "/run/confined/") {
				return fmt.Errorf("%s: the listen entry %q lies in /run/confined, which holds the sockets of the connection limiters", configuredService.Name, entry)
			}
			// Two spellings of one port name one socket.
			if !isPath {
				address = strconv.Itoa(port.port)
				if port.namespace != nil {
					address = *port.namespace + ":" + address
				}
			}
			if listened[protocol+":"+address] {
				return fmt.Errorf("%s: the listen entry %q names the socket of an earlier entry", configuredService.Name, entry)
			}
			listened[protocol+":"+address] = true
		}
		for _, limitedListener := range configuredService.LimitedListen {
			addresses := []string{limitedListener.Address}
			if limitedListener.ServiceAddress != nil {
				addresses = append(addresses, *limitedListener.ServiceAddress)
			}
			for _, address := range addresses {
				if parsed, err := netip.ParseAddrPort(address); err != nil || !parsed.Addr().Is4() || parsed.Port() == 0 {
					return fmt.Errorf("%s: the limited_listen address %q is other than an IPv4 address, a colon, and a port from 1 to 65535", configuredService.Name, address)
				}
			}
			if limitedListener.ServiceAddress != nil && configuredService.PrivateNetworkNamespace == nil {
				return fmt.Errorf("%s: the service_address %s needs a private_network_namespace", configuredService.Name, *limitedListener.ServiceAddress)
			}
			if len(limitedListener.Sources) == 0 {
				return fmt.Errorf("%s: the limited_listen table of %s needs one source or more", configuredService.Name, limitedListener.Address)
			}
			for _, prefix := range limitedListener.Sources {
				if _, err := netip.ParsePrefix(prefix); err != nil {
					return fmt.Errorf("%s: the limited_listen source %q is other than an address, a slash, and a prefix length", configuredService.Name, prefix)
				}
			}
			if limitedListener.ConnectionsPerMinute < 1 || limitedListener.OpenConnections < 1 || limitedListener.BlockSeconds < 0 {
				return fmt.Errorf("%s: the limited_listen table of %s needs connections_per_minute and open_connections of 1 or more and block_seconds of 0 or more", configuredService.Name, limitedListener.Address)
			}
		}
		if network := configuredService.PrivateNetworkNamespace; network != nil {
			if network.ProxyPort == nil && len(network.Destinations) > 0 {
				return fmt.Errorf("%s: destinations needs a proxy_port", configuredService.Name)
			}
			if network.ProxyPort != nil && (*network.ProxyPort < 1 || *network.ProxyPort > 65535) {
				return fmt.Errorf("%s: the proxy_port %d is outside 1 to 65535", configuredService.Name, *network.ProxyPort)
			}
			for _, destination := range network.Destinations {
				host, port, err := net.SplitHostPort(destination)
				if portNumber, portErr := strconv.ParseUint(port, 10, 16); err != nil || host == "" || portErr != nil || portNumber == 0 {
					return fmt.Errorf("%s: the destination %q is other than a host, a colon, and a port from 1 to 65535", configuredService.Name, destination)
				}
			}
		}
		if configuredService.NetworkNamespace != nil && (!namespaceNames[*configuredService.NetworkNamespace] || configuredService.PrivateNetworkNamespace != nil) {
			return fmt.Errorf("%s: network_namespace holds a name of network_namespaces and stands without private_network_namespace, unlike %q", configuredService.Name, *configuredService.NetworkNamespace)
		}
		if configuredService.EverySeconds != nil && *configuredService.EverySeconds < 1 {
			return fmt.Errorf("%s: every_seconds is 1 or more", configuredService.Name)
		}
		if settings.DropPrivileges != nil && configuredService.EverySeconds != nil {
			return fmt.Errorf("%s: every_seconds needs an init that keeps its privileges", configuredService.Name)
		}
		if (configuredService.UserNumber != nil || configuredService.GroupNumber != nil) && !configuredService.userAndGroup.named() {
			return fmt.Errorf("%s: a service names a user_number and a group_number from 1 to %d together", configuredService.Name, highestAccountNumber)
		}
		// The subreaper, which takes over each output, limits every name.
		if configuredService.UnlimitedLog && settings.DropPrivileges != nil {
			return fmt.Errorf("%s: unlimited_log is set beside drop_privileges", configuredService.Name)
		}
		if configuredService.OutsideDomains && (configuredService.userAndGroup != (userAndGroup{}) || configuredService.confinement != (confinement{}) || !configuredService.inMachineNetwork()) {
			return fmt.Errorf("%s: outside_domains is for a service of user 0 without user and group numbers, confinement settings, private_network_namespace, and network_namespace", configuredService.Name)
		}
		for _, directory := range configuredService.OwnedDirectories {
			if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory || directory == "/" {
				return fmt.Errorf("%s: the owned directory %q is other than an absolute path below / without '.', '..', and a doubled or last slash", configuredService.Name, directory)
			}
			for _, other := range settings.Services {
				for _, otherDirectory := range other.OwnedDirectories {
					if other.Name != configuredService.Name && (directory == otherDirectory || strings.HasPrefix(directory, otherDirectory+"/")) {
						return fmt.Errorf("%s: the owned directory %s lies in the owned directory %s of %s", configuredService.Name, directory, otherDirectory, other.Name)
					}
				}
			}
		}
		if configuredService.UserNumber == nil && len(configuredService.OwnedDirectories) > 0 {
			return fmt.Errorf("%s: owned_directories needs a user_number and a group_number", configuredService.Name)
		}
		if configuredService.UserNumber != nil {
			if holderName, taken := users[*configuredService.UserNumber]; taken {
				return fmt.Errorf("%s: user_number %d belongs to %s", configuredService.Name, *configuredService.UserNumber, holderName)
			}
			serviceUsers[*configuredService.UserNumber] = "the service " + configuredService.Name
		}
	}
	for user, holderName := range serviceUsers {
		users[user] = holderName
	}
	for _, configuredService := range settings.Services {
		var helpers []launchSettings
		var cgroupEndings []string
		for index, limitedListener := range configuredService.LimitedListen {
			helpers = append(helpers, limitedListener.statedSettings())
			cgroupEndings = append(cgroupEndings, limiterCgroupEnding+strconv.Itoa(index))
		}
		if configuredService.PrivateNetworkNamespace != nil && configuredService.PrivateNetworkNamespace.ProxyPort != nil {
			helpers = append(helpers, configuredService.PrivateNetworkNamespace.statedSettings())
			cgroupEndings = append(cgroupEndings, proxyCgroupEnding)
		}
		for _, other := range settings.Services {
			if ending, cut := strings.CutPrefix(other.Name, configuredService.Name); cut && slices.Contains(cgroupEndings, ending) {
				return fmt.Errorf("%s: the name is the cgroup of a helper of the service %s", other.Name, configuredService.Name)
			}
		}
		for _, helper := range helpers {
			if !helper.named() {
				return fmt.Errorf("%s: each limited_listen and each private_network_namespace with a proxy_port names a user_number and a group_number from 1 to %d", configuredService.Name, highestAccountNumber)
			}
			if helper.AllowedSystemCalls == nil {
				return fmt.Errorf("%s: each limited_listen and each private_network_namespace with a proxy_port names the allowed_system_calls of its helper", configuredService.Name)
			}
			if holderName, taken := users[*helper.UserNumber]; taken {
				return fmt.Errorf("%s: the user_number %d of a helper belongs to %s", configuredService.Name, *helper.UserNumber, holderName)
			}
			users[*helper.UserNumber] = "a helper of the service " + configuredService.Name
		}
	}
	if settings.PacketFilter != nil {
		return settings.packetFilterRefusal()
	}
	return nil
}

// load reads the configuration of the file into loaded and returns why the init refuses it.
func load(configurationFile string) error {
	content, err := os.ReadFile(configurationFile)
	if err != nil {
		return err
	}
	// A null would leave its setting absent, which lifts the confinement that the setting names.
	for tokens := jsontext.NewDecoder(bytes.NewReader(content)); ; {
		token, err := tokens.ReadToken()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if token.Kind() == 'n' {
			return fmt.Errorf("%s: null stands where a value belongs", tokens.StackPointer())
		}
	}
	// A misspelled or repeated key would otherwise start its service without the confinement the key names.
	// The decoder refuses a repeated key and matches each name in its exact case.
	if !skipDenyByDefault {
		if content, err = denyByDefault(content); err != nil {
			return err
		}
	}
	if err := jsonv2.Unmarshal(content, &loaded, jsonv2.RejectUnknownMembers(true)); err != nil {
		return err
	}
	return loaded.refusal()
}

func capabilitiesRefusal(capabilities *[]string) error {
	if capabilities != nil {
		for _, name := range *capabilities {
			if !slices.Contains(capabilityNames, name) {
				return fmt.Errorf("unknown capability %q", name)
			}
		}
	}
	return nil
}

const pathAssignment = "PATH=/usr/sbin:/usr/bin"

var mountFlags = map[string]uintptr{
	"ro": syscall.MS_RDONLY, "nosuid": syscall.MS_NOSUID, "nodev": syscall.MS_NODEV, "noexec": syscall.MS_NOEXEC,
	"bind": syscall.MS_BIND, "remount": syscall.MS_REMOUNT, "relatime": syscall.MS_RELATIME,
}

// The init writes 0 to this file beside each memory.max, and it logs once that the file is absent.
const swapLimit = "memory.swap.max"

var swapLimitAbsent sync.Once

type copiedOutput struct {
	name      string
	copyEnded chan struct{}
}

// waitStatusChannels holds, for each child that a caller waits for, the channel that receives its wait status.
// childrenThatEndInitWhenExited names each child that the subreaper watches. outputs names each pipe that a
// child writes and a log copier copies to the log. waitStatusChannelsLock guards the three maps.
var (
	waitStatusChannelsLock        sync.Mutex
	waitStatusChannels            = map[int]chan syscall.WaitStatus{}
	childrenThatEndInitWhenExited = map[int]string{}
	outputs                       = map[*os.File]copiedOutput{}
	logCopiers                    sync.WaitGroup
	logLock                       sync.Mutex
	// The standard error that PID 1 inherits stops reaching the console in the real root of an SELinux
	// system, so each image of the init opens the console itself.
	logOutput = os.Stderr
)

func logLine(name, line string) {
	logLock.Lock()
	fmt.Fprintf(logOutput, "confined: %s: %s\n", name, line)
	logLock.Unlock()
}

// waitForEveryChild collects every child, the orphans that PID 1 inherits included, so one loop is the only caller of wait.
func waitForEveryChild() {
	childSignals := make(chan os.Signal, 1)
	signal.Notify(childSignals, syscall.SIGCHLD)
	for range childSignals {
		for {
			var status syscall.WaitStatus
			waitStatusChannelsLock.Lock()
			pid, err := syscall.Wait4(-1, &status, syscall.WNOHANG, nil)
			if done, waited := waitStatusChannels[pid]; waited {
				done <- status
				delete(waitStatusChannels, pid)
			}
			waitStatusChannelsLock.Unlock()
			if pid <= 0 || err != nil {
				break
			}
		}
	}
}

// The channel that start returns receives the child's wait status once the log copier has logged every line of the
// child's output, or a second after the child ended while the copier still reads, and the copier then goes on.
// The file that start returns reads the launch report, which launchFailure takes.
func start(name string, command, environment []string, files []*os.File, cgroup *string, limits map[string]string, endsInitWhenExited, unlimitedLog bool, cloneFlags uintptr) (int, chan syscall.WaitStatus, *os.File, error) {
	reader, writer, err := os.Pipe()
	if err != nil {
		return 0, nil, nil, err
	}
	report, reportWriter, err := os.Pipe()
	if err != nil {
		return 0, nil, nil, err
	}
	// The init's /dev/null lies on a writable mount, whose mode a child of user 0 could change through descriptor 0.
	empty, emptyWriter, err := os.Pipe()
	if err != nil {
		return 0, nil, nil, err
	}
	emptyWriter.Close()
	defer empty.Close()
	child := exec.Command(command[0], command[1:]...)
	child.Stdin = empty
	child.Stdout, child.Stderr, child.ExtraFiles = writer, writer, append(slices.Clone(files), reportWriter)
	// Of two entries of one name, the child gets the later one, so the service's environment cannot replace this one.
	child.Env = append(append([]string{pathAssignment}, environment...), reportVariable+"="+strconv.Itoa(2+len(child.ExtraFiles)))
	child.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if cgroup != nil {
		if err := os.MkdirAll(*cgroup, 0o755); err != nil {
			return 0, nil, nil, err
		}
		// Each limit is a file of the cgroup and its content, written before the child exists.
		for file, content := range limits {
			if _, err := os.Stat(*cgroup + "/" + file); file == swapLimit && os.IsNotExist(err) {
				swapLimitAbsent.Do(func() {
					logLine("cgroups", "passed over "+swapLimit+", which is absent, as in a kernel without CONFIG_SWAP")
				})
				continue
			}
			if err := os.WriteFile(*cgroup+"/"+file, []byte(content), 0o644); err != nil {
				return 0, nil, nil, err
			}
		}
		// System V objects and POSIX message queues live in the interprocess communication namespace, which ends with its last process.
		child.SysProcAttr.Cloneflags = syscall.CLONE_NEWIPC | cloneFlags
	}
	ended, copyEnded, done := make(chan syscall.WaitStatus, 1), make(chan struct{}), make(chan syscall.WaitStatus, 1)
	waitStatusChannelsLock.Lock()
	// The child starts in the init's cgroup, which its launch image leaves for the cgroup of its settings.
	err = child.Start()
	var pid int
	if err == nil {
		pid = child.Process.Pid
		// waitForEveryChild waits for every child by its number, so the descriptor that Start opened for this one goes.
		child.Process.Release()
		waitStatusChannels[pid] = ended
		outputs[reader] = copiedOutput{name, copyEnded}
		if endsInitWhenExited && loaded.DropPrivileges != nil {
			childrenThatEndInitWhenExited[pid] = name
		}
		// stop and the privilege drop wait for the copiers under the lock, where a count that rose meanwhile would race.
		logCopiers.Add(1)
	}
	waitStatusChannelsLock.Unlock()
	writer.Close()
	reportWriter.Close()
	if err != nil {
		reader.Close()
		report.Close()
		return 0, nil, nil, err
	}
	go func() {
		// A step is the one child without a cgroup.
		// A run without PID 1 logs a build's output, every line of which is wanted.
		logcopier.Lines(reader, name, cgroup != nil && !unlimitedLog && os.Getpid() == 1, logLine)
		close(copyEnded)
		logCopiers.Done()
		waitStatusChannelsLock.Lock()
		delete(outputs, reader)
		waitStatusChannelsLock.Unlock()
		reader.Close()
	}()
	go func() {
		status := <-ended
		select {
		case <-copyEnded:
		case <-time.After(time.Second):
		}
		done <- status
	}()
	return pid, done, report, nil
}

// writersClosed reports whether every write end of the pipe is closed, whatever the pipe still holds.
func writersClosed(pipe *os.File) (closed bool) {
	connection, err := pipe.SyscallConn()
	if err != nil {
		return false
	}
	connection.Control(func(descriptor uintptr) {
		poller, err := syscall.EpollCreate1(syscall.EPOLL_CLOEXEC)
		if err != nil {
			return
		}
		defer syscall.Close(poller)
		// The kernel reports a hangup whatever events an entry asks for.
		events := []syscall.EpollEvent{{Fd: int32(descriptor)}}
		if syscall.EpollCtl(poller, syscall.EPOLL_CTL_ADD, int(descriptor), &events[0]) != nil {
			return
		}
		ready, err := syscall.EpollWait(poller, events, 0)
		closed = err == nil && ready == 1 && events[0].Events&syscall.EPOLLHUP != 0
	})
	return closed
}

func mount(source string, mountedFilesystem filesystem) error {
	var flags uintptr
	for _, name := range mountedFilesystem.MountFlags {
		flags |= mountFlags[name]
	}
	if err := os.MkdirAll(mountedFilesystem.Target, 0o755); err != nil {
		return err
	}
	return syscall.Mount(source, mountedFilesystem.Target, mountedFilesystem.Filesystem, flags, mountedFilesystem.MountOptions)
}

// partitionDevice reads the kernel's own list of block devices, so it needs no udev.
func partitionDevice(name string, deadline time.Time) (string, error) {
	for {
		entries, _ := filepath.Glob("/sys/class/block/*/uevent")
		for _, entry := range entries {
			content, _ := os.ReadFile(entry)
			if strings.Contains("\n"+string(content), "\nPARTNAME="+name+"\n") {
				return "/dev/" + filepath.Base(filepath.Dir(entry)), nil
			}
		}
		if time.Now().After(deadline) {
			return "", fmt.Errorf("no partition named %q appeared", name)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func perform(index int, configuredStep step) error {
	seconds := 90
	if configuredStep.TimeoutSeconds != nil {
		seconds = *configuredStep.TimeoutSeconds
	}
	deadline := time.Now().Add(time.Duration(seconds) * time.Second)
	switch {
	case configuredStep.Mount != nil:
		return mount(configuredStep.Mount.Source, configuredStep.Mount.filesystem)
	case configuredStep.Partition != nil:
		device, err := partitionDevice(configuredStep.Partition.PartitionTableName, deadline)
		if err != nil {
			return err
		}
		return mount(device, configuredStep.Partition.filesystem)
	case len(configuredStep.RunCommand) > 0:
		var cgroup *string
		if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil && !configuredStep.disabled(metadataBlockDefault) {
			logLine("metadata block", fmt.Sprintf("passed over for step %d, because /sys/fs/cgroup holds no cgroup2", index))
		} else if !configuredStep.disabled(metadataBlockDefault) {
			path := serviceCgroup(stepCgroupName)
			blocked, err := blockMetadata(path, nil)
			if err != nil {
				return err
			}
			if blocked {
				cgroup = &path
			}
		}
		// A step stays outside the signal and abstract socket scopes, so it takes its lists as outside_domains.
		command, files := throughLaunch(resolvedCommand(configuredStep.RunCommand), nil, launchSettings{Capabilities: configuredStep.Capabilities, confinement: configuredStep.confinement, OutsideDomains: true, defaultSettings: configuredStep.defaultSettings}, nil, cgroup)
		pid, done, report, err := start(configuredStep.RunCommand[0], command, nil, files, nil, nil, false, false, 0)
		// The child holds its own copy of the socket for call notifications, the one file that a step gets.
		for _, file := range files {
			file.Close()
		}
		if err != nil {
			return err
		}
		// A step that failed to launch ends with a status other than 0.
		report.Close()
		select {
		case status := <-done:
			if status.ExitStatus() != 0 {
				return fmt.Errorf("%v ended with status %d", configuredStep.RunCommand, status.ExitStatus())
			}
			return nil
		case <-time.After(time.Until(deadline)):
			syscall.Kill(pid, syscall.SIGKILL)
			return fmt.Errorf("%v ran past %d seconds", configuredStep.RunCommand, seconds)
		}
	case configuredStep.ExecuteAgain:
		// The exec ends every copier, so it first waits for those whose output no process can still write.
		var unlogged []chan struct{}
		waitStatusChannelsLock.Lock()
		for pipe, copied := range outputs {
			if writersClosed(pipe) {
				unlogged = append(unlogged, copied.copyEnded)
			}
		}
		waitStatusChannelsLock.Unlock()
		for _, copyEnded := range unlogged {
			<-copyEnded
		}
		// A new policy gives PID 1 its own domain only at an exec, so the next step starts in a new image.
		return syscall.Exec("/proc/self/exe", []string{"execute_again", strconv.Itoa(index + 1)}, os.Environ())
	}
	// The one action that the step sets is switch_root.
	root := configuredStep.SwitchRoot.Target
	for _, moved := range []string{"/proc", "/sys", "/dev", "/run"} {
		if err := syscall.Mount(moved, root+moved, "", syscall.MS_MOVE, ""); err != nil {
			return fmt.Errorf("moving %s: %w", moved, err)
		}
	}
	if err := os.Chdir(root); err != nil {
		return err
	}
	if err := syscall.Mount(".", "/", "", syscall.MS_MOVE, ""); err != nil {
		return err
	}
	if err := syscall.Chroot("."); err != nil {
		return err
	}
	if err := os.Chdir("/"); err != nil {
		return err
	}
	return syscall.Exec("/proc/self/exe", []string{executeNewInitName, configuredStep.SwitchRoot.NewInit}, []string{pathAssignment})
}

// architectureNumbers holds an architecture's audit value and the numbers of the system calls that the
// filters name. A test compares setns with setnsNumber, which the generator reads for the launch image's own
// setns call.
type architectureNumbers struct {
	architecture, clone, clone3, unshare, setns, ioctl, socket, execve, write, exitGroup, personality uint32
	listen, mmap, mprotect, pkeyMprotect, shmat                                                       uint32
	socketpair, prlimit64, setsockopt, futex, rtSigreturn                                             uint32
}

var systemCallNumbers = map[string]architectureNumbers{
	"arm64": {personality: 92, architecture: 0xc00000b7, clone: 220, clone3: 435, unshare: 97, setns: 268, ioctl: 29, socket: 198, execve: 221, write: 64, exitGroup: 94, listen: 201, mmap: 222, mprotect: 226, pkeyMprotect: 288, shmat: 196, socketpair: 199, prlimit64: 261, setsockopt: 208, futex: 98, rtSigreturn: 139},
	"amd64": {personality: 135, architecture: 0xc000003e, clone: 56, clone3: 435, unshare: 272, setns: 308, ioctl: 16, socket: 41, execve: 59, write: 1, exitGroup: 231, listen: 50, mmap: 9, mprotect: 10, pkeyMprotect: 329, shmat: 30, socketpair: 53, prlimit64: 302, setsockopt: 54, futex: 202, rtSigreturn: 15},
}

// A socketKind is a name of the allowed_sockets setting. Without socketType, every type and protocol of the
// family match, and a netlink name with a protocol matches that protocol alone. With socketType, the protocol is
// 0 or the named one, which keeps out MPTCP, SCTP, and ICMP sockets.
type socketKind struct {
	name                         string
	family, socketType, protocol uint32
}

var socketKinds = []socketKind{
	{name: "unix", family: syscall.AF_UNIX},
	{name: "netlink", family: syscall.AF_NETLINK},
	{"tcp4", syscall.AF_INET, syscall.SOCK_STREAM, syscall.IPPROTO_TCP},
	{"tcp6", syscall.AF_INET6, syscall.SOCK_STREAM, syscall.IPPROTO_TCP},
	{"udp4", syscall.AF_INET, syscall.SOCK_DGRAM, syscall.IPPROTO_UDP},
	{"udp6", syscall.AF_INET6, syscall.SOCK_DGRAM, syscall.IPPROTO_UDP},
	// socket takes the Ethernet protocol of IPv4, 0x0800, in network byte order.
	{"packet:ipv4", syscall.AF_PACKET, syscall.SOCK_DGRAM, 0x0008},
	{name: "netlink:route", family: syscall.AF_NETLINK, protocol: 0},
	{name: "netlink:usersock", family: syscall.AF_NETLINK, protocol: 2},
	{name: "netlink:sock_diag", family: syscall.AF_NETLINK, protocol: 4},
	{name: "netlink:nflog", family: syscall.AF_NETLINK, protocol: 5},
	{name: "netlink:xfrm", family: syscall.AF_NETLINK, protocol: 6},
	{name: "netlink:selinux", family: syscall.AF_NETLINK, protocol: 7},
	{name: "netlink:iscsi", family: syscall.AF_NETLINK, protocol: 8},
	{name: "netlink:audit", family: syscall.AF_NETLINK, protocol: 9},
	{name: "netlink:fib_lookup", family: syscall.AF_NETLINK, protocol: 10},
	{name: "netlink:connector", family: syscall.AF_NETLINK, protocol: 11},
	{name: "netlink:netfilter", family: syscall.AF_NETLINK, protocol: 12},
	{name: "netlink:kobject_uevent", family: syscall.AF_NETLINK, protocol: 15},
	{name: "netlink:generic", family: syscall.AF_NETLINK, protocol: 16},
	{name: "netlink:scsitransport", family: syscall.AF_NETLINK, protocol: 18},
	{name: "netlink:ecryptfs", family: syscall.AF_NETLINK, protocol: 19},
	{name: "netlink:rdma", family: syscall.AF_NETLINK, protocol: 20},
	{name: "netlink:crypto", family: syscall.AF_NETLINK, protocol: 21},
	{name: "netlink:smc", family: syscall.AF_NETLINK, protocol: 22},
}

// installsFilter reports whether a process gets a filter, which one without lists and without byDefault goes without.
func installsFilter(lists confinement, byDefault bool) bool {
	return lists.AllowedSystemCalls != nil || lists.AllowedSockets != nil || lists.AllowedIoctls != nil || lists.AllowedArguments != nil || byDefault
}

// refusesListen reports whether the lists permit no TCP port to bind and permit a TCP socket. Landlock passes
// a listen on an unbound socket, which gives the socket a port of the kernel's choice.
func refusesListen(lists confinement) bool {
	return lists.BindTCPPorts != nil && len(*lists.BindTCPPorts) == 0 && permitsTCPSocket(lists)
}

// staticallyLinked reports whether the file is an ELF program without an interpreter, which the kernel maps
// whole, so it asks for no executable mapping of its own. Any other file, a script included, reports false.
func staticallyLinked(path string) bool {
	program, err := elf.Open(path)
	if err != nil {
		return false
	}
	defer program.Close()
	return !slices.ContainsFunc(program.Progs, func(segment *elf.Prog) bool { return segment.Type == elf.PT_INTERP })
}

// systemCallFilter returns the seccomp program of allowed_system_calls, allowed_sockets, and allowed_arguments,
// each nil without its setting. Fixed, argument, and socket rules come ahead of the list, so they hold for a call that the list
// names. Without the list, byDefault adds the default filter of a process with the capabilities.
func systemCallFilter(allowed *[]int, sockets *[]string, arguments *argumentRules, callNumbers architectureNumbers, capabilityBits uint64, byDefault, refuseListen, refuseExecutableMappings bool) []syscall.SockFilter {
	// The kernel's data holds the call's number at offset 0, the architecture at 4, and the low word of
	// argument i at 16+8*i. The kernel reads the flags of clone and the request of ioctl from that word.
	loadNumber := syscall.SockFilter{Code: loadWord, K: 0}
	// A rule's instructions run for its call alone, and one that ends in loadNumber goes on to the list. The code
	// 0x05 jumps over K instructions, a count of 32 bits, where a conditional jump holds 8.
	rule := func(systemCallNumber uint32, instructions ...syscall.SockFilter) []syscall.SockFilter {
		return append([]syscall.SockFilter{{Code: jumpEqual, Jt: 1, K: systemCallNumber}, {Code: 0x05, K: uint32(len(instructions))}}, instructions...)
	}
	// The code 0x45 is BPF_JMP|BPF_JSET|BPF_K.
	withoutFlags := func(mask uint32) []syscall.SockFilter {
		return []syscall.SockFilter{{Code: loadWord, K: 16}, {Code: 0x45, Jf: 1, K: mask}, refuse, loadNumber}
	}
	filter := filterPrologue(callNumbers)
	if refuseListen {
		filter = append(filter, rule(callNumbers.listen, refuse)...)
	}
	if refuseExecutableMappings {
		// Memory-deny-write-execute passes a file mapped twice, writable and then executable, as a memfd can be.
		// The third argument of mmap, mprotect, and pkey_mprotect holds PROT_EXEC, and that of shmat SHM_EXEC.
		for _, mapping := range []struct{ number, flag uint32 }{{callNumbers.mmap, syscall.PROT_EXEC},
			{callNumbers.mprotect, syscall.PROT_EXEC}, {callNumbers.pkeyMprotect, syscall.PROT_EXEC}, {callNumbers.shmat, 0x8000}} {
			filter = append(filter, rule(mapping.number, syscall.SockFilter{Code: loadWord, K: 32},
				syscall.SockFilter{Code: 0x45, Jf: 1, K: mapping.flag}, refuse, loadNumber)...)
		}
	}
	if arguments != nil {
		// Call 425 is io_uring_setup, whose rings set socket options and advise memory past seccomp. refusedCalls
		// refuses it for the default filter and allowed_sockets alone, so the argument rules refuse it here.
		filter = append(filter, rule(425, refuse)...)
		filter = append(filter, arguments.filterRules(callNumbers.architecture)...)
		// The flags of clone3 are in memory, which a filter cannot read. A filter without a list or the default filter
		// holds no other rule for the call.
		if _, ruled := (*arguments)["clone"]; ruled {
			filter = append(filter, rule(callNumbers.clone3, syscall.SockFilter{Code: returnValue, K: failWith | uint32(syscall.ENOSYS)})...)
		}
	}
	// AF_ALG (38) reaches the kernel's cryptography, and AF_VSOCK (40) reaches the host of a virtual machine.
	if byDefault && sockets == nil {
		filter = append(filter, rule(callNumbers.socket, syscall.SockFilter{Code: loadWord, K: 16}, syscall.SockFilter{Code: jumpEqual, Jt: 1, K: 38},
			syscall.SockFilter{Code: jumpEqual, Jf: 1, K: 40}, refuse, loadNumber)...)
	}
	// socket takes its family, its type with flags above the low four bits, and its protocol. A match allows the call.
	var socketRule, pairRule []syscall.SockFilter
	if sockets != nil {
		var instructions []syscall.SockFilter
		for _, kind := range socketKinds {
			if !slices.Contains(*sockets, kind.name) {
				continue
			}
			match := []syscall.SockFilter{allow}
			if kind.family == syscall.AF_NETLINK && kind.name != "netlink" {
				match = []syscall.SockFilter{{Code: loadWord, K: 32}, {Code: jumpEqual, Jf: 1, K: kind.protocol}, allow}
			}
			if kind.socketType != 0 {
				match = []syscall.SockFilter{{Code: loadWord, K: 24}, {Code: 0x54, K: 0xf}, {Code: jumpEqual, Jf: 4, K: kind.socketType},
					{Code: loadWord, K: 32}, {Code: jumpEqual, Jt: 1, K: 0}, {Code: jumpEqual, Jf: 1, K: kind.protocol}, allow}
			}
			instructions = append(instructions, syscall.SockFilter{Code: loadWord, K: 16}, syscall.SockFilter{Code: jumpEqual, Jf: uint8(len(match)), K: kind.family})
			instructions = append(instructions, match...)
		}
		instructions = append(instructions, refuse)
		socketRule = rule(callNumbers.socket, instructions...)
		// A pair of connected Unix streams or sequenced packets reaches only its partner, so it passes ahead of
		// the socket rule.
		pairRule = rule(callNumbers.socketpair, append([]syscall.SockFilter{
			{Code: loadWord, K: 16}, {Code: jumpEqual, Jf: 5, K: syscall.AF_UNIX},
			{Code: loadWord, K: 24}, {Code: 0x54, K: 0xf}, {Code: jumpEqual, Jt: 1, K: syscall.SOCK_STREAM}, {Code: jumpEqual, Jf: 1, K: syscall.SOCK_SEQPACKET},
			allow,
		}, instructions...)...)
	}
	missing := syscall.SockFilter{Code: returnValue, K: failWith | uint32(syscall.ENOSYS)}
	// The mask of clone holds CLONE_NEWTIME, CLONE_NEWNS, CLONE_NEWCGROUP, CLONE_NEWUTS, CLONE_NEWIPC, CLONE_NEWUSER,
	// CLONE_NEWPID, and CLONE_NEWNET, and the mask of unshare every bit but its three flags that make no namespace.
	namespaces := append(rule(callNumbers.clone, withoutFlags(0x7e020080)...),
		rule(callNumbers.unshare, withoutFlags(^uint32(syscall.CLONE_FS|syscall.CLONE_FILES|syscall.CLONE_SYSVSEM))...)...)
	namespaces = append(namespaces, rule(callNumbers.setns, refuse)...)
	namespaces = append(namespaces, rule(callNumbers.clone3, missing)...)
	terminalInput := rule(callNumbers.ioctl, syscall.SockFilter{Code: loadWord, K: 24}, syscall.SockFilter{Code: jumpEqual, Jt: 1, K: terminalInputRequests[0]}, syscall.SockFilter{Code: jumpEqual, Jf: 1, K: terminalInputRequests[1]}, refuse, loadNumber)
	// The values of personality that pass are those of Podman's default profile, which leave READ_IMPLIES_EXEC out.
	personalityRule := rule(callNumbers.personality, syscall.SockFilter{Code: loadWord, K: 16},
		syscall.SockFilter{Code: jumpEqual, Jf: 1, K: 0}, allow,
		syscall.SockFilter{Code: jumpEqual, Jf: 1, K: 8}, allow,
		syscall.SockFilter{Code: jumpEqual, Jf: 1, K: 0x20000}, allow,
		syscall.SockFilter{Code: jumpEqual, Jf: 1, K: 0x20008}, allow,
		syscall.SockFilter{Code: jumpEqual, Jf: 1, K: 0xffffffff}, allow,
		refuse)
	if allowed == nil {
		// Without a list every other call passes, so the filter refuses x32 calls.
		filter = append(filter, refuseX32...)
		// The rings of io_uring make sockets past a socket rule, and bpf changes the packet filter.
		for _, refused := range refusedCalls {
			if number, known := refused.numbers[callNumbers.architecture]; known && (sockets != nil && (refused.name == "io_uring_setup" || refused.name == "bpf") || byDefault && refused.permittedBy&capabilityBits == 0) {
				filter = append(filter, rule(number, refuse)...)
			}
		}
		if byDefault {
			// A C library takes "Function not implemented" for a call past highestSystemCall as a kernel without it.
			filter = append(filter, syscall.SockFilter{Code: 0x25, Jf: 1, K: highestSystemCall}, missing)
			filter = append(filter, terminalInput...)
			if capabilityBits&sysAdmin == 0 {
				filter = append(filter, namespaces...)
			}
			filter = append(filter, personalityRule...)
		}
		filter = append(filter, socketRule...)
		filter = append(filter, pairRule...)
		return append(filter, allow)
	}
	filter = append(filter, namespaces...)
	filter = append(filter, terminalInput...)
	// The socket and personality rules allow their calls, so each stands only where the list holds its call.
	if slices.Contains(*allowed, int(callNumbers.socket)) {
		filter = append(filter, socketRule...)
	}
	if slices.Contains(*allowed, int(callNumbers.socketpair)) {
		filter = append(filter, pairRule...)
	}
	if slices.Contains(*allowed, int(callNumbers.personality)) {
		filter = append(filter, personalityRule...)
	}
	// With write and exit_group, an image whose execve failed reports the error and ends. The other four are the
	// calls of the image's Go runtime before its execve.
	for _, systemCallNumber := range append(*allowed, int(callNumbers.execve), int(callNumbers.write), int(callNumbers.exitGroup),
		int(callNumbers.mmap), int(callNumbers.futex), int(callNumbers.rtSigreturn), int(callNumbers.prlimit64)) {
		filter = append(filter, syscall.SockFilter{Code: jumpEqual, Jf: 1, K: uint32(systemCallNumber)}, allow)
	}
	return append(filter, refuse)
}

// launch runs in a second image of the init. It confines its own thread, which the exec turns into the
// service's only thread, so the filter always admits execve.
func launch(settings launchSettings, command []string) error {
	runtime.LockOSThread()
	// A write of 0 moves the writing process, so the launch image enters the cgroup ahead of every other act.
	if settings.Cgroup != nil {
		if err := os.WriteFile(*settings.Cgroup+"/cgroup.procs", []byte("0"), 0); err != nil {
			return err
		}
	}
	// A kernel without SELinux serves no context to read.
	if settings.SELinuxContext != nil {
		if _, err := os.ReadFile("/proc/thread-self/attr/current"); err == nil {
			if err := os.WriteFile("/proc/thread-self/attr/exec", []byte(*settings.SELinuxContext), 0); err != nil {
				return fmt.Errorf("selinux_context: %w", err)
			}
		}
	}
	// The flag comes ahead of the filters, and the exec of the command keeps it.
	if !settings.disabled(writableExecutableMemoryBlockDefault) {
		if errno := setMDWE(refuseExecGain); errno != 0 {
			return fmt.Errorf("PR_SET_MDWE: %w", errno)
		}
	} else if inherited, err := inheritedMDWE(); err != nil {
		return fmt.Errorf("PR_GET_MDWE: %w", err)
	} else if inherited {
		return fmt.Errorf("an outer parent set PR_SET_MDWE, which every process beneath it keeps, so %s stays in force", writableExecutableMemoryBlockDefault)
	}
	if settings.NetworkNamespaceDescriptor != nil {
		if _, _, errno := syscall.RawSyscall(setnsNumber, uintptr(*settings.NetworkNamespaceDescriptor), syscall.CLONE_NEWNET, 0); errno != 0 {
			return fmt.Errorf("setns: %w", errno)
		}
		syscall.Close(*settings.NetworkNamespaceDescriptor)
	}
	devices := settings.listedDevices()
	capabilityBits := listedCapabilities(settings.Capabilities)
	protects, privateDevices := mountDefaults(settings.defaultSettings, capabilityBits, settings.listsPaths())
	if settings.ImageRoot != nil {
		if err := enterImageRoot(*settings.ImageRoot, devices); err != nil {
			return fmt.Errorf("the image's root: %w", err)
		}
		path, err := exec.LookPath(command[0])
		if err != nil {
			return err
		}
		command[0] = path
	} else if !settings.OpensCommandAlone && (protects || privateDevices) {
		err := enterMountNamespace()
		// The masks take the /dev/null of the machine, so they precede the new /dev.
		if err == nil && protects {
			err = protectPaths()
		}
		if err == nil && privateDevices {
			var openedDevices []tree
			if openedDevices, err = openDevices(devices); err == nil {
				err = mountDevices(openedDevices)
			}
		}
		if err != nil {
			return fmt.Errorf("the mount namespace: %w", err)
		}
	}
	handledPortAccesses := uint64(0)
	rules := [][2]uint64{}
	if settings.AllowedSockets == nil && (settings.ConnectTCPPorts != nil || settings.BindTCPPorts != nil) {
		// Landlock's port rules pass every MPTCP socket, so a port list holds only where MPTCP is off or
		// absent. An allowed_sockets list keeps out MPTCP sockets itself. The kernel lacks MPTCP where /proc/sys/net holds its ipv4 directory and no mptcp directory.
		enabled, err := os.ReadFile("/proc/sys/net/mptcp/enabled")
		_, errMPTCP := os.Stat("/proc/sys/net/mptcp")
		_, errIPv4 := os.Stat("/proc/sys/net/ipv4")
		if strings.TrimSpace(string(enabled)) != "0" && !(os.IsNotExist(errMPTCP) && errIPv4 == nil) {
			return fmt.Errorf("a TCP port list needs net.mptcp.enabled=0, which read %q %v", enabled, err)
		}
	}
	// The accesses are LANDLOCK_ACCESS_NET bits: BIND_TCP 1, CONNECT_TCP 2, BIND_UDP 4, and CONNECT_SEND_UDP 8. The
	// UDP bits take Landlock version 10, and an older kernel refuses the ruleset.
	for access, ports := range map[uint64]*[]int{1: settings.BindTCPPorts, 2: settings.ConnectTCPPorts, 4: settings.BindUDPPorts, 8: settings.ConnectUDPPorts} {
		if ports != nil {
			handledPortAccesses |= access
			for _, port := range *ports {
				rules = append(rules, [2]uint64{access, uint64(port)})
			}
		}
	}
	// The subreaper keeps the init's root, and every other process with a path list takes a root of its own.
	if settings.listsPaths() {
		var writePaths, readPaths []string
		if settings.WritePaths != nil {
			writePaths = *settings.WritePaths
		}
		for _, list := range []*[]string{settings.ReadPaths, settings.ExecutePaths} {
			if list != nil {
				readPaths = append(readPaths, *list...)
			}
		}
		// The root holds each listed device and each directory of sockets, and the Landlock rules below grant them.
		readPaths = append(readPaths, devices...)
		if settings.ConnectUnixPaths != nil {
			readPaths = append(readPaths, *settings.ConnectUnixPaths...)
		}
		if err := enterMinimalRoot(command[0], readPaths, writePaths); err != nil {
			return fmt.Errorf("the minimal root: %w", err)
		}
	}
	// The command is read here, ahead of the user change and the Landlock domain, which can keep it from reading.
	refuseExecutableMappings := !settings.disabled(executableMappingBlockDefault) && (settings.ForceExecutableMappingBlock || staticallyLinked(command[0]))
	// The groups of the process that started the init would otherwise reach each service and helper.
	if groups, err := syscall.Getgroups(); privileged && (err != nil || len(groups) > 0) {
		if err := syscall.Setgroups(nil); err != nil {
			return fmt.Errorf("setgroups: %w", err)
		}
	}
	takeCapabilities := func() error {
		if !privileged && settings.UserNumber == nil && settings.Capabilities == nil {
			return nil
		}
		// The prctl call is PR_CAPBSET_DROP, which takes CAP_SETPCAP, so the bounding set goes before the
		// user and group numbers. It fails with EINVAL past the kernel's last capability.
		for capability := uintptr(0); ; capability++ {
			if capabilityBits&(1<<capability) != 0 {
				continue
			}
			if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, 24, capability, 0); errno == syscall.EINVAL {
				break
			} else if errno != 0 {
				return fmt.Errorf("dropping capability %d from the bounding set: %w", capability, errno)
			}
		}
		if settings.UserNumber != nil {
			// The prctl call is PR_SET_KEEPCAPS, under which this thread keeps its permitted set when the
			// user changes from 0.
			if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, 8, 1, 0); errno != 0 {
				return fmt.Errorf("keeping capabilities: %w", errno)
			}
			if err := syscall.Setresgid(*settings.GroupNumber, *settings.GroupNumber, *settings.GroupNumber); err != nil {
				return fmt.Errorf("setresgid: %w", err)
			}
			if err := syscall.Setresuid(*settings.UserNumber, *settings.UserNumber, *settings.UserNumber); err != nil {
				return fmt.Errorf("setresuid: %w", err)
			}
		}
		// The header names version 3 of the sets and the calling thread. The data holds the effective,
		// permitted, and inheritable words of capabilities 0 to 31 and then those of 32 to 63.
		low, high := uint32(capabilityBits), uint32(capabilityBits>>32)
		header, sets := [2]uint32{0x20080522, 0}, [6]uint32{low, low, low, high, high, high}
		if _, _, errno := syscall.RawSyscall(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&header)), uintptr(unsafe.Pointer(&sets)), 0); errno != 0 {
			return fmt.Errorf("capset: %w", errno)
		}
		// The prctl call is PR_CAP_AMBIENT with PR_CAP_AMBIENT_RAISE. A user other than 0 keeps its
		// capabilities across an exec through the ambient set.
		for capability := range capabilityNames {
			if capabilityBits&(1<<capability) != 0 {
				if _, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL, 47, 2, uintptr(capability), 0, 0, 0); errno != 0 {
					return fmt.Errorf("raising %s in the ambient set: %w", capabilityNames[capability], errno)
				}
			}
		}
		return nil
	}
	// Without no-new-privileges, Landlock and seccomp take CAP_SYS_ADMIN, so the capabilities then go after them.
	// PR_SET_NO_NEW_PRIVS lets a thread without it restrict itself.
	noNewPrivileges := !privileged || setsNoNewPrivileges(settings.userAndGroup, settings.Capabilities, settings.confinement, settings.NetworkNamespaceDescriptor != nil, settings.OutsideDomains)
	// With CAP_SYS_ADMIN they go ahead all the same, so an allowed_system_calls list need not name the calls that take them.
	takesCapabilitiesFirst := noNewPrivileges || capabilityBits&sysAdmin != 0
	if takesCapabilitiesFirst {
		if err := takeCapabilities(); err != nil {
			return err
		}
	}
	if noNewPrivileges {
		if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, 38, 1, 0); errno != 0 {
			return errno
		}
	}
	// The ruleset's three words are the handled filesystem accesses, the handled network accesses, and
	// the scopes. Scope 1 is LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET and scope 2 is LANDLOCK_SCOPE_SIGNAL, so
	// the process connects to abstract sockets and sends signals inside its own domain alone. An
	// outside_domains service and a step go without the scopes, and a step's lists still hold.
	handled := [3]uint64{1: handledPortAccesses}
	if !settings.OutsideDomains {
		handled[2] = 1 | 2
	}
	restrictsFiles := settings.OpensCommandAlone || settings.listsPaths()
	if restrictsFiles {
		// The 16 filesystem accesses of Landlock's version 6 are the bits from LANDLOCK_ACCESS_FS_EXECUTE on.
		handled[0] = 1<<16 - 1
	}
	version, errno := landlockVersion()
	if errno != 0 {
		return fmt.Errorf("the version of Landlock: %w", errno)
	}
	socketAccess, err := socketPathAccess(settings.ConnectUnixPaths, restrictsFiles, int(version))
	if err != nil {
		return err
	}
	handled[0] |= socketAccess
	// The kernel refuses a ruleset that handles nothing.
	if handled != ([3]uint64{}) {
		// The three calls are landlock_create_ruleset, landlock_add_rule with LANDLOCK_RULE_NET_PORT, and
		// landlock_restrict_self, whose numbers every architecture shares.
		ruleset, _, errno := syscall.Syscall(444, uintptr(unsafe.Pointer(&handled)), unsafe.Sizeof(handled), 0)
		if errno != 0 {
			return fmt.Errorf("landlock_create_ruleset: %w", errno)
		}
		// permit adds a landlock_path_beneath_attr rule, which holds the accesses in 8 bytes and a descriptor in 4.
		// Its type is LANDLOCK_RULE_PATH_BENEATH, and a rule on a file takes the accesses of a file alone.
		permit := func(path string, access uint64) error {
			// The flag 0x200000 is O_PATH, which opens a file that the process may execute and may not read.
			file, err := syscall.Open(path, 0x200000|syscall.O_CLOEXEC, 0)
			if err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
			var status syscall.Stat_t
			if err := syscall.Fstat(file, &status); err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
			if status.Mode&syscall.S_IFMT != syscall.S_IFDIR {
				access &= 1 | 2 | 4 | 16384 | 32768
			}
			var rule [12]byte
			binary.NativeEndian.PutUint64(rule[:], access)
			binary.NativeEndian.PutUint32(rule[8:], uint32(file))
			if _, _, errno := syscall.Syscall6(445, ruleset, 1, uintptr(unsafe.Pointer(&rule)), 0, 0, 0); errno != 0 {
				return fmt.Errorf("%s: landlock_add_rule: %w", path, errno)
			}
			return nil
		}
		if restrictsFiles {
			if err := permit(command[0], 1|4); err != nil {
				return err
			}
		}
		// Each list's accesses are LANDLOCK_ACCESS_FS bits: EXECUTE 1, WRITE_FILE 2, READ_FILE 4, READ_DIR 8, REMOVE_DIR
		// 16, REMOVE_FILE 32, MAKE_DIR 128, MAKE_REG 256, MAKE_SOCK 512, MAKE_FIFO 1024, MAKE_SYM 4096, REFER 8192, TRUNCATE 16384.
		// A device takes WRITE_FILE, READ_FILE, READ_DIR where the entry is a directory, and IOCTL_DEV 32768.
		// The domain takes a rule for a device only where it handles the accesses of files.
		if !restrictsFiles {
			devices = nil
		}
		for _, list := range []struct {
			paths  *[]string
			access uint64
		}{
			{&devices, 2 | 4 | 8 | 32768},
			{settings.ConnectUnixPaths, socketAccess},
			{settings.ReadPaths, 4 | 8},
			{settings.WritePaths, 2 | 4 | 8 | 16 | 32 | 128 | 256 | 512 | 1024 | 4096 | 8192 | 16384},
			{settings.ExecutePaths, 1 | 4},
		} {
			if list.paths != nil {
				for _, path := range *list.paths {
					if err := permit(path, list.access); err != nil {
						return err
					}
				}
			}
		}
		for _, rule := range rules {
			if _, _, errno := syscall.Syscall6(445, ruleset, 2, uintptr(unsafe.Pointer(&rule)), 0, 0, 0); errno != 0 {
				return fmt.Errorf("landlock_add_rule: %w", errno)
			}
		}
		if _, _, errno := syscall.Syscall(446, ruleset, 0, 0); errno != 0 {
			return fmt.Errorf("landlock_restrict_self: %w", errno)
		}
	}
	callNumbers, known := systemCallNumbers[runtime.GOARCH]
	if !known {
		return fmt.Errorf("no system call numbers for %s", runtime.GOARCH)
	}
	byDefault := !settings.disabled(systemCallFilterDefault)
	// The ioctl filter precedes the other one, which can refuse the prctl that installs a filter.
	if settings.AllowedIoctls != nil {
		if err := installFilter(ioctlFilter(*settings.AllowedIoctls, callNumbers)); err != nil {
			return fmt.Errorf("the filter of allowed_ioctls: %w", err)
		}
	}
	// These three filters precede the last one, whose list can refuse the calls that install a filter.
	if !settings.disabled(otherProcessLimitsBlockDefault) {
		if err := installFilter(otherProcessLimitsFilter(callNumbers)); err != nil {
			return fmt.Errorf("the filter of other processes' limits: %w", err)
		}
	}
	if settings.HoldsPacketSocket || settings.AllowedSockets != nil && slices.Contains(*settings.AllowedSockets, "packet:ipv4") {
		if err := installFilter(packetBypassFilter(callNumbers)); err != nil {
			return fmt.Errorf("the filter of packet sockets: %w", err)
		}
	}
	if err := filterNotifiedCalls(&settings, callNumbers); err != nil {
		return fmt.Errorf("the filter of notified calls: %w", err)
	}
	// A list of ports to bind without a socket for its notifications refuses each listen.
	refuseListen := refusesListen(settings.confinement) || notifiesListens(settings.confinement) && settings.NotificationDescriptor == nil
	if installsFilter(settings.confinement, byDefault) || refuseListen || refuseExecutableMappings {
		filter := systemCallFilter((*[]int)(settings.AllowedSystemCalls), settings.AllowedSockets, settings.AllowedArguments, callNumbers, capabilityBits, byDefault, refuseListen, refuseExecutableMappings)
		if err := installFilter(filter); err != nil {
			return err
		}
	}
	if !takesCapabilitiesFirst {
		if err := takeCapabilities(); err != nil {
			return err
		}
	}
	return syscall.Exec(command[0], command, os.Environ())
}

var errNeverExecuted = fmt.Errorf("the launch image never executed the command")

// verify stops the machine and stays in its call when the kernel reports a started service otherwise than
// its configuration. It compares for five seconds, the time a child may take to reach its image, then kills a launch
// image that still runs, with errNeverExecuted. It returns the image's reported error, and an ended service passes.
func verify(pid int, configuredService service, cgroup string, networkNamespace, report *os.File) error {
	deadline := time.Now().Add(5 * time.Second)
	if err := launchFailure(report, deadline); err != nil {
		return err
	}
	// The launch image is the init's own file, which a command of that file never leaves.
	var own, command syscall.Stat_t
	syscall.Stat("/proc/self/exe", &own)
	ownCommand := len(configuredService.Command) > 0 && syscall.Stat(configuredService.Command[0], &command) == nil && command.Dev == own.Dev && command.Ino == own.Ino
	compare := func() error {
		process := "/proc/" + strconv.Itoa(pid)
		status, err := os.ReadFile(process + "/status")
		if err != nil || strings.Contains(string(status), "\nState:\tZ ") {
			return nil
		}
		var running syscall.Stat_t
		if !ownCommand && syscall.Stat(process+"/exe", &running) == nil && running.Dev == own.Dev && running.Ino == own.Ino {
			return errNeverExecuted
		}
		if setsNoNewPrivileges(configuredService.userAndGroup, configuredService.Capabilities, configuredService.confinement, networkNamespace != nil, configuredService.OutsideDomains) && !strings.Contains(string(status), "\nNoNewPrivs:\t1\n") {
			return fmt.Errorf("%s runs without no-new-privileges", configuredService.Name)
		}
		if installsFilter(configuredService.confinement, !configuredService.disabled(systemCallFilterDefault)) && !strings.Contains(string(status), "\nSeccomp:\t2\n") {
			return fmt.Errorf("%s runs without its system call filter", configuredService.Name)
		}
		if configuredService.UserNumber != nil {
			// Each line holds the real, effective, saved, and filesystem number.
			for line, accountNumber := range map[string]int{"Uid": *configuredService.UserNumber, "Gid": *configuredService.GroupNumber} {
				if !strings.Contains(string(status), fmt.Sprintf("\n%s:\t%d\t%d\t%d\t%d\n", line, accountNumber, accountNumber, accountNumber, accountNumber)) {
					return fmt.Errorf("%s runs with another %s than %d", configuredService.Name, line, accountNumber)
				}
			}
		}
		// A service can give up listed capabilities itself, so each set holds no capability outside the list.
		capabilityBits := listedCapabilities(configuredService.Capabilities)
		for _, set := range []string{"CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"} {
			_, rest, _ := strings.Cut(string(status), "\n"+set+":\t")
			line, _, _ := strings.Cut(rest, "\n")
			if capabilitySetBits, err := strconv.ParseUint(line, 16, 64); err != nil || capabilitySetBits&^capabilityBits != 0 {
				return fmt.Errorf("%s runs with capabilities outside its list in %s", configuredService.Name, set)
			}
		}
		_, rest, _ := strings.Cut(string(status), "\nGroups:")
		if groups, _, _ := strings.Cut(rest, "\n"); strings.TrimSpace(groups) != "" {
			return fmt.Errorf("%s runs with supplementary groups", configuredService.Name)
		}
		if content, err := os.ReadFile(process + "/cgroup"); err == nil {
			if membership := strings.TrimSpace(string(content)); membership != "0::"+strings.TrimPrefix(cgroup, "/sys/fs/cgroup") {
				return fmt.Errorf("%s runs in cgroup %q", configuredService.Name, membership)
			}
		}
		if initInterprocessCommunicationNamespace, err := os.Readlink("/proc/self/ns/ipc"); err == nil {
			if running, err := os.Readlink(process + "/ns/ipc"); err == nil && running == initInterprocessCommunicationNamespace {
				return fmt.Errorf("%s runs in the init's interprocess communication namespace", configuredService.Name)
			}
		}
		protects, privateDevices := mountDefaults(configuredService.defaultSettings, capabilityBits, configuredService.listsPaths())
		if configuredService.listsPaths() || configuredService.ImageRoot != nil || protects || privateDevices {
			initMountNamespace, errInit := os.Readlink("/proc/self/ns/mnt")
			if running, err := os.Readlink(process + "/ns/mnt"); err == nil && errInit == nil && running == initMountNamespace {
				return fmt.Errorf("%s runs in the init's mount namespace", configuredService.Name)
			}
		}
		if networkNamespace != nil {
			expected, _ := os.Readlink("/proc/self/fd/" + strconv.Itoa(int(networkNamespace.Fd())))
			if running, err := os.Readlink(process + "/ns/net"); err == nil && running != expected {
				return fmt.Errorf("%s runs in network namespace %s", configuredService.Name, running)
			}
		}
		if content, err := os.ReadFile(process + "/attr/current"); err == nil && configuredService.SELinuxContext != nil {
			if context := strings.TrimRight(string(content), "\x00\n"); context != *configuredService.SELinuxContext {
				return fmt.Errorf("%s runs as %q", configuredService.Name, context)
			}
		}
		return nil
	}
	mismatch := compare()
	for ; mismatch != nil && time.Now().Before(deadline); mismatch = compare() {
		time.Sleep(10 * time.Millisecond)
	}
	if mismatch == errNeverExecuted {
		killCgroup(cgroup)
		// A launch image that has yet to enter the cgroup ends by its number, which stays its own until
		// waitForEveryChild has waited for it.
		waitStatusChannelsLock.Lock()
		if _, running := waitStatusChannels[pid]; running {
			syscall.Kill(pid, syscall.SIGKILL)
		}
		waitStatusChannelsLock.Unlock()
		// The next start makes the directory anew, because some kernels end at once each process
		// that starts in a cgroup after its cgroup.kill was written.
		removeCgroup(cgroup)
		return mismatch
	}
	if mismatch != nil {
		logLine("failed", mismatch.Error())
		syscall.Kill(os.Getpid(), syscall.SIGTERM)
		select {}
	}
	return nil
}

// resolvedCommand returns a copy of the command whose name, without a slash, is its file on the init's PATH,
// because the launch image executes a path.
func resolvedCommand(command []string) []string {
	resolved := slices.Clone(command)
	if path, err := exec.LookPath(resolved[0]); err == nil {
		resolved[0] = path
	}
	return resolved
}

// throughLaunch returns the command and files that start a command through the launch image of the init,
// which enters the cgroup when one is given. The network namespace becomes the last file, whose descriptor number the launch image receives.
func throughLaunch(command []string, files []*os.File, settings launchSettings, networkNamespace *os.File, cgroup *string) ([]string, []*os.File) {
	settings.Cgroup = cgroup
	if networkNamespace != nil {
		files = append(files, networkNamespace)
		descriptor := 2 + len(files)
		settings.NetworkNamespaceDescriptor = &descriptor
	}
	// An init that drops its privileges executes another program, which ends the answering of notifications.
	listens := notifiesListens(settings.confinement)
	if listens || loaded.DropPrivileges == nil && settings.notifiesScheduling() {
		var ports []int
		if listens {
			ports = *settings.BindTCPPorts
		}
		if received, err := receiveCallNotifications(ports, files); err == nil {
			files = received
			descriptor := 2 + len(files)
			settings.NotificationDescriptor = &descriptor
		}
	}
	encoded, _ := json.Marshal(settings)
	return append([]string{"/proc/self/exe", "launch", string(encoded)}, command...), files
}

// The pause before a restart doubles from firstPause to longestPause, and a run of longestPause or more
// starts it over. time.Since and time.After measure both on the monotonic clock.
var firstPause, longestPause = 5 * time.Second, 5 * time.Minute

type restartPause time.Duration

// next returns the pause that follows a run of the given length, which is 0 for a start that failed.
func (pause *restartPause) next(ran time.Duration) time.Duration {
	if *pause == 0 || ran >= longestPause {
		*pause = restartPause(firstPause)
	} else {
		*pause = min(2**pause, restartPause(longestPause))
	}
	return time.Duration(*pause)
}

// waitBeforeStart logs a pause longer than the first and reports whether ending closed within the pause.
func waitBeforeStart(name string, pause time.Duration, ending <-chan struct{}) bool {
	if pause > firstPause {
		logLine(name, fmt.Sprintf("the next start follows in %d seconds", pause/time.Second))
	}
	select {
	case <-time.After(pause):
		return false
	case <-ending:
		return true
	}
}

// startHelper starts a helper of a service through the launch image and returns the function that ends
// it and removes its cgroup. An init that keeps its privileges starts the helper again a restartPause
// after each time it ends, and an init that drops them returns the error of the one start.
func startHelper(name string, command []string, settings launchSettings, networkNamespace *os.File, cgroup string, files ...*os.File) (func(), error) {
	passed := len(files)
	command, files = throughLaunch(command, files, settings, networkNamespace, &cgroup)
	// The files past the caller's are the namespace, which the caller closes, and the socket for call notifications,
	// which ends with the helper.
	notificationSockets := files[passed:]
	if networkNamespace != nil {
		notificationSockets = notificationSockets[1:]
	}
	var began time.Time
	startVerified := func() (chan syscall.WaitStatus, error) {
		began = time.Now()
		var pid int
		var done chan syscall.WaitStatus
		var report *os.File
		var err error
		// A helper in a private network namespace reaches only the addresses of that namespace.
		if networkNamespace == nil {
			_, err = blockMetadata(cgroup, nil)
		}
		if err == nil {
			pid, done, report, err = start(name, command, nil, files, &cgroup, map[string]string{"memory.max": "256M", swapLimit: "0", "memory.oom.group": "1", "pids.max": "256"}, true, false, 0)
		}
		if err == nil {
			if err = verify(pid, service{Name: name, userAndGroup: settings.userAndGroup, confinement: settings.confinement}, cgroup, networkNamespace, report); err != nil {
				<-done
			}
		}
		return done, err
	}
	done, err := startVerified()
	if loaded.DropPrivileges != nil {
		return func() {}, err
	}
	ending, ended := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ended)
		var pause restartPause
		for {
			var ran time.Duration
			if err != nil {
				logLine(name, err.Error())
			} else {
				select {
				case <-done:
					endRun(cgroup)
				case <-ending:
					if err := killCgroup(cgroup); err != nil {
						logLine(name, err.Error())
						return
					}
					<-done
				}
				ran = time.Since(began)
			}
			if waitBeforeStart(name, pause.next(ran), ending) {
				os.Remove(cgroup)
				return
			}
			done, err = startVerified()
		}
	}()
	return func() {
		close(ending)
		<-ended
		for _, file := range notificationSockets {
			file.Close()
		}
	}, nil
}

// newNetworkNamespace returns the file of a new network namespace, whose loopback interface is up.
func newNetworkNamespace() (*os.File, error) {
	var namespace *os.File
	made := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		err := syscall.Unshare(syscall.CLONE_NEWNET)
		// A new namespace starts with MPTCP on, and launch refuses a port list wherever this write failed.
		os.WriteFile("/proc/sys/net/mptcp/enabled", []byte("0"), 0)
		if err == nil {
			var socket int
			if socket, err = syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0); err == nil {
				err = loopback.BringUp(socket)
				syscall.Close(socket)
			}
		}
		if err == nil {
			namespace, err = os.Open("/proc/thread-self/ns/net")
		}
		made <- err
	}()
	err := <-made
	return namespace, err
}

// inNetworkNamespace calls act on a thread that has entered the namespace, so a socket that act makes belongs to
// the namespace. The goroutine leaves the thread locked, so Go ends the thread with it and runs no other goroutine
// in the namespace.
func inNetworkNamespace(namespace *os.File, act func() error) error {
	acted := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		if _, _, errno := syscall.RawSyscall(setnsNumber, namespace.Fd(), syscall.CLONE_NEWNET, 0); errno != 0 {
			acted <- fmt.Errorf("setns: %w", errno)
			return
		}
		acted <- act()
	}()
	return <-acted
}

var networkNamespaces = map[string]*os.File{}

// makeNetworkNamespaces makes each namespace of network_namespaces and its interfaces. The kernel makes each
// interface on a request from the init's network, so an interface that holds a socket keeps it there.
func makeNetworkNamespaces(namespaces []namedNetworkNamespace) error {
	for _, namespace := range namespaces {
		file, err := newNetworkNamespace()
		if err != nil {
			return fmt.Errorf("network namespace %s: %w", namespace.Name, err)
		}
		networkNamespaces[namespace.Name] = file
		for _, networkInterface := range namespace.Interfaces {
			// struct ifinfomsg holds the family, the type, the index, the flags, and the change mask, each 0 for a new
			// interface. The attribute 28 is IFLA_NET_NS_FD and the attribute 1 inside IFLA_LINKINFO is IFLA_INFO_KIND, two
			// numbers that Go's syscall package leaves unnamed.
			body := append(make([]byte, 16), routenetlink.Attribute(syscall.IFLA_IFNAME, append([]byte(networkInterface.Name), 0))...)
			body = append(body, routenetlink.Attribute(28, binary.NativeEndian.AppendUint32(nil, uint32(file.Fd())))...)
			body = append(body, routenetlink.Attribute(syscall.IFLA_LINKINFO, routenetlink.Attribute(1, []byte(networkInterface.Type)))...)
			if err := routenetlink.Request(syscall.RTM_NEWLINK, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, body); err != nil {
				return fmt.Errorf("network namespace %s: making the interface %s of type %s: %w", namespace.Name, networkInterface.Name, networkInterface.Type, err)
			}
		}
	}
	return nil
}

// supervise sends to started once, after the first start, or after the first run of a service with Wait.
func supervise(configuredService service, started chan<- error) {
	cgroup := serviceCgroup(configuredService.Name)
	var files []*os.File
	var networkNamespace *os.File
	// A failed attempt at the sockets, the private network namespace, and the helpers calls releases, so the next
	// attempt starts from nothing. An attempt that succeeds serves every later run of the command.
	var releases []func()
	prepare := func() error {
		if configuredService.NetworkNamespace != nil {
			networkNamespace = networkNamespaces[*configuredService.NetworkNamespace]
		}
		for _, entry := range configuredService.Listen {
			network, address, _ := strings.Cut(entry, ":")
			var file *os.File
			var err error
			if listened, isPort := parsePortListen(entry); isPort {
				bind := func() error {
					var err error
					if listened.protocol == "udp" {
						var socket net.PacketConn
						if socket, err = net.ListenPacket("udp", ":"+strconv.Itoa(listened.port)); err == nil {
							file, err = socket.(*net.UDPConn).File()
							socket.Close()
						}
					} else {
						var listener net.Listener
						if listener, err = net.Listen("tcp", ":"+strconv.Itoa(listened.port)); err == nil {
							file, err = listener.(*net.TCPListener).File()
							listener.Close()
						}
					}
					return err
				}
				if listened.namespace == nil {
					err = bind()
				} else {
					err = inNetworkNamespace(networkNamespaces[*listened.namespace], bind)
				}
			}
			switch network {
			case "packet":
				// refusal has checked the entry, so it holds a port.
				port, _ := packetListenPort(entry)
				file, err = udpPacketSocket(port)
			case "unix":
				// An earlier boot or attempt can leave its socket file. Any other file at the path fails the start.
				if information, statErr := os.Lstat(address); statErr == nil && information.Mode()&os.ModeSocket != 0 {
					os.Remove(address)
				}
				var listener net.Listener
				if listener, err = net.Listen("unix", address); err == nil {
					// The descriptor of file keeps the socket, and the path stays for its clients.
					listener.(*net.UnixListener).SetUnlinkOnClose(false)
					file, err = listener.(*net.UnixListener).File()
					listener.Close()
				}
				if err == nil {
					// A service that writes the directory can put a link at the path. The numbers are AT_FDCWD and
					// AT_SYMLINK_NOFOLLOW, under which the mode reaches the file at the path alone.
					err = syscall.Fchmodat(-100, address, 0o666, 0x100)
				}
			}
			if err != nil {
				file.Close()
				return fmt.Errorf("listening on %s: %w", entry, err)
			}
			files = append(files, file)
		}
		if configuredService.PrivateNetworkNamespace != nil {
			var proxyListener *os.File
			own, err := os.Executable()
			var failure error
			if networkNamespace, failure = newNetworkNamespace(); failure == nil && configuredService.PrivateNetworkNamespace.ProxyPort != nil {
				failure = inNetworkNamespace(networkNamespace, func() error {
					socket, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
					if err != nil {
						return err
					}
					proxyListener = os.NewFile(uintptr(socket), "proxy listener")
					if err := syscall.Bind(socket, &syscall.SockaddrInet4{Port: *configuredService.PrivateNetworkNamespace.ProxyPort, Addr: [4]byte{127, 0, 0, 1}}); err != nil {
						return err
					}
					return syscall.Listen(socket, syscall.SOMAXCONN)
				})
			}
			if failure != nil {
				err = failure
			}
			// The namespace ends with its last descriptor, once the goroutine's thread has ended.
			releases = append(releases, func() {
				networkNamespace.Close()
				proxyListener.Close()
			})
			if err != nil {
				return fmt.Errorf("private network namespace: %w", err)
			}
			if proxyListener != nil {
				var endProxy func()
				endProxy, err = startHelper(configuredService.Name+"-proxy", append([]string{filepath.Join(filepath.Dir(own), "outbound-proxy")}, configuredService.PrivateNetworkNamespace.Destinations...),
					launchSettings{userAndGroup: configuredService.PrivateNetworkNamespace.userAndGroup, confinement: proxyConfinement(configuredService.PrivateNetworkNamespace.AllowedSystemCalls, configuredService.PrivateNetworkNamespace.Destinations)}, nil, cgroup+proxyCgroupEnding, proxyListener)
				releases = append(releases, endProxy)
			}
			if err != nil {
				return fmt.Errorf("outbound proxy: %w", err)
			}
		}
		for index, limitedListener := range configuredService.LimitedListen {
			socketPath := "/run/confined/" + configuredService.Name + "-" + strconv.Itoa(index) + ".sock"
			limiterCgroup := cgroup + limiterCgroupEnding + strconv.Itoa(index)
			own, err := os.Executable()
			var tcpListener, unixListener net.Listener
			var tcpListenerFile, unixListenerFile *os.File
			if err == nil {
				// Every limiter passes through the directory, and each socket admits its own limiter alone.
				err = os.MkdirAll(filepath.Dir(socketPath), 0o711)
			}
			if err == nil {
				os.Remove(socketPath)
				tcpListener, err = net.Listen("tcp4", limitedListener.Address)
			}
			if err == nil {
				tcpListenerFile, err = tcpListener.(*net.TCPListener).File()
				tcpListener.Close()
			}
			releases = append(releases, func() {
				tcpListenerFile.Close()
				os.Remove(socketPath)
			})
			if err == nil && limitedListener.ServiceAddress == nil {
				if unixListener, err = net.Listen("unix", socketPath); err == nil {
					unixListenerFile, err = unixListener.(*net.UnixListener).File()
					// The descriptor of unixListenerFile keeps the socket, and the path stays for the limiter.
					unixListener.(*net.UnixListener).SetUnlinkOnClose(false)
					unixListener.Close()
				}
				if err == nil {
					err = os.Chown(socketPath, *limitedListener.UserNumber, *limitedListener.GroupNumber)
				}
				if err == nil {
					err = os.Chmod(socketPath, 0o600)
				}
				files = append(files, unixListenerFile)
			}
			if err != nil {
				return fmt.Errorf("listening on %s: %w", limitedListener.Address, err)
			}
			format := "plain"
			if limitedListener.ProxyProtocol {
				format = "proxy-protocol"
			}
			command := append([]string{filepath.Join(filepath.Dir(own), "connection-limiter"), socketPath, strconv.Itoa(limitedListener.ConnectionsPerMinute),
				strconv.Itoa(limitedListener.OpenConnections), strconv.Itoa(limitedListener.BlockSeconds), format}, limitedListener.Sources...)
			// A limiter joins the service's network namespace only to reach an address that the service binds there.
			var limiterNamespace *os.File
			if limitedListener.ServiceAddress != nil {
				command[1] = *limitedListener.ServiceAddress
				limiterNamespace = networkNamespace
			}
			endLimiter, err := startHelper(configuredService.Name+"-limiter", command, launchSettings{userAndGroup: limitedListener.userAndGroup, confinement: limiterConfinement(limitedListener.AllowedSystemCalls, command[1])}, limiterNamespace, limiterCgroup, tcpListenerFile)
			releases = append(releases, endLimiter)
			if err != nil {
				return fmt.Errorf("connection limiter: %w", err)
			}
		}
		for _, directory := range configuredService.OwnedDirectories {
			// Each component opens as a directory inside the one before it, so a symbolic link that
			// another service left on the path fails the start.
			descriptor, err := syscall.Open("/", syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
			for _, component := range strings.Split(directory[1:], "/") {
				if err == nil {
					if err = syscall.Mkdirat(descriptor, component, 0o755); err == syscall.EEXIST {
						err = nil
					}
				}
				if err == nil {
					var componentDescriptor int
					componentDescriptor, err = syscall.Openat(descriptor, component, syscall.O_NOFOLLOW|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
					syscall.Close(descriptor)
					descriptor = componentDescriptor
				}
			}
			if err == nil {
				err = syscall.Fchown(descriptor, *configuredService.UserNumber, *configuredService.GroupNumber)
			}
			if err == nil {
				err = syscall.Fchmod(descriptor, 0o700)
			}
			if err == nil && configuredService.DiskMax != nil {
				err = limitDisk(descriptor, *configuredService.UserNumber, *configuredService.DiskMax)
			}
			syscall.Close(descriptor)
			if err != nil {
				return fmt.Errorf("%s: %w", directory, err)
			}
		}
		return nil
	}
	var command []string
	var pause restartPause
	for first := true; ; first = false {
		var err error
		if command == nil {
			if err = prepare(); err == nil {
				// The launch of a service with an image_root looks up a name of its command in that root.
				if command = configuredService.Command; configuredService.ImageRoot == nil {
					command = resolvedCommand(command)
				}
				// Every service starts through the launch image, which makes its Landlock domain unless it is outside_domains.
				command, files = throughLaunch(command, files, launchSettings{userAndGroup: configuredService.userAndGroup, Capabilities: configuredService.Capabilities, confinement: configuredService.confinement, OutsideDomains: configuredService.OutsideDomains, ImageRoot: configuredService.ImageRoot, ForceExecutableMappingBlock: !skipDenyByDefault && !configuredService.OutsideDomains, defaultSettings: configuredService.defaultSettings, SELinuxContext: configuredService.SELinuxContext, HoldsPacketSocket: configuredService.holdsPacketSocket()}, networkNamespace, &cgroup)
			} else {
				releaseInReverse(releases)
				for _, file := range files {
					file.Close()
				}
				files, networkNamespace, releases = nil, nil, nil
			}
		}
		var pid int
		var done chan syscall.WaitStatus
		var report *os.File
		began := time.Now()
		if err == nil {
			// Under memory.oom.group, a kill for want of memory ends every process of the cgroup.
			limits := map[string]string{"memory.oom.group": "1", "pids.max": "4096"}
			if configuredService.TasksMax != nil {
				limits["pids.max"] = strings.Trim(string(*configuredService.TasksMax), `"`)
			}
			if configuredService.MemoryMax != nil {
				limits["memory.max"], limits[swapLimit] = *configuredService.MemoryMax, "0"
			}
			if configuredService.CPUMax != nil {
				limits["cpu.max"] = *configuredService.CPUMax
			}
			// Each start reads the arguments file again, one argument from each line.
			arguments := slices.Clone(command)
			if configuredService.ArgumentsFile != nil {
				var content []byte
				if content, err = os.ReadFile(*configuredService.ArgumentsFile); len(content) > 0 {
					arguments = append(arguments, strings.Split(strings.TrimSuffix(string(content), "\n"), "\n")...)
				}
			}
			allowed := allowedAddresses(configuredService.Name)
			if err == nil {
				err = allowRestrictedAddresses(configuredService.Name, cgroup, allowed)
			}
			if err == nil {
				err = limitDestinations(configuredService, cgroup)
			}
			if err == nil {
				err = limitIO(cgroup, configuredService.IOMax)
			}
			// A private network namespace holds its loopback interface alone. A named one can hold an interface that
			// routes to a metadata address, so its services keep the block.
			if err == nil && configuredService.PrivateNetworkNamespace == nil && !configuredService.disabled(metadataBlockDefault) {
				_, err = blockMetadata(cgroup, allowed)
			}
			if err == nil {
				// The launch image is PID 1 of the namespace, so its /proc shows the image's processes alone.
				var cloneFlags uintptr
				if configuredService.ImageRoot != nil {
					cloneFlags = syscall.CLONE_NEWPID
				}
				pid, done, report, err = start(configuredService.Name, arguments, configuredService.Environment, files, &cgroup, limits, configuredService.Restart, configuredService.UnlimitedLog, cloneFlags)
			}
		}
		if done != nil {
			if err = verify(pid, configuredService, cgroup, networkNamespace, report); err != nil {
				<-done
				done = nil
			}
		}
		// Only a command that started has a run, whose end and status the lines below wait for and log.
		ran := done != nil
		var status syscall.WaitStatus
		if err == nil && (configuredService.Wait || !first) {
			status = <-done
			done = nil
		}
		if first {
			if err == nil && configuredService.Wait && status.ExitStatus() != 0 {
				err = fmt.Errorf("ended with status %d", status.ExitStatus())
			}
			started <- err
		} else if err != nil {
			logLine(configuredService.Name, "the start failed: "+err.Error())
		}
		if done != nil {
			status = <-done
		}
		var lasted time.Duration
		if ran {
			lasted = time.Since(began)
			logLine(configuredService.Name, fmt.Sprintf("ended with status %d", status.ExitStatus()))
		}
		restarts := configuredService.Restart && loaded.DropPrivileges == nil
		if ran && (configuredService.EverySeconds != nil || restarts) {
			endRun(cgroup)
		}
		switch {
		case configuredService.EverySeconds != nil && ran:
			// A service with every_seconds runs on a schedule, so each start that succeeds keeps the interval.
			pause = 0
			time.Sleep(time.Duration(*configuredService.EverySeconds) * time.Second)
		case configuredService.EverySeconds != nil:
			waitBeforeStart(configuredService.Name, max(time.Duration(*configuredService.EverySeconds)*time.Second, pause.next(0)), nil)
		case restarts:
			waitBeforeStart(configuredService.Name, pause.next(lasted), nil)
		default:
			// PID 1 keeps a finished service's helpers. A run without PID 1 ends them before it exits.
			if os.Getpid() != 1 {
				releaseInReverse(releases)
			}
			return
		}
	}
}

// stop ends every process, mounts each filesystem read-only, and has the kernel restart the machine or power it off.
func stop(rebootCommand int) {
	// start makes each child under this lock, which stays held from here on.
	waitStatusChannelsLock.Lock()
	// PID 1 inherits each process whose parent ended, so ECHILD means that every process has ended.
	childrenEnd := func() bool {
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			for {
				pid, err := syscall.Wait4(-1, nil, syscall.WNOHANG, nil)
				if err == syscall.ECHILD {
					return true
				}
				if pid <= 0 {
					break
				}
			}
		}
		return false
	}
	syscall.Kill(-1, syscall.SIGTERM)
	if !childrenEnd() {
		syscall.Kill(-1, syscall.SIGKILL)
		childrenEnd()
	}
	syscall.Sync()
	// Without a /proc, as before the first step, the root is the one mount that the init knows.
	targets := []string{"/"}
	mounts, _ := os.ReadFile("/proc/self/mountinfo")
	for _, line := range strings.Split(string(mounts), "\n") {
		if fields := strings.Fields(line); len(fields) > 4 {
			// The kernel writes a space, a tab, a line end, and a backslash of the path as an octal number.
			targets = append(targets, strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(fields[4]))
		}
	}
	for _, target := range targets {
		// Inside a user namespace, the kernel keeps the filesystems of the machine around it as they are.
		if err := syscall.Mount("", target, "", syscall.MS_REMOUNT|syscall.MS_RDONLY, ""); err != nil && !inUserNamespace() {
			logLine("failed", fmt.Sprintf("mounting %s read-only: %v", target, err))
		}
	}
	// The request 0x5409 is TCSBRK, which with 1 returns once the console has sent every logged line. An output that
	// a service left in a socket of the init stays open, and a console that an XOFF stopped sends nothing.
	logged := make(chan struct{})
	go func() {
		logCopiers.Wait()
		syscall.Syscall(syscall.SYS_IOCTL, logOutput.Fd(), 0x5409, 1)
		close(logged)
	}()
	select {
	case <-logged:
	case <-time.After(time.Second):
	}
	syscall.Reboot(rebootCommand)
	os.Exit(1)
}

// The main goroutine keeps the main thread, so a goroutine that changes its thread's namespace runs on
// another one and /proc/1 keeps describing the init.
func init() {
	runtime.LockOSThread()
}

func main() {
	// The launch image is always a child of the init, which names it /proc/self/exe. In the PID namespace of a
	// service with an image_root, it is PID 1 too.
	isInit := os.Getpid() == 1 && !(len(os.Args) > 3 && os.Args[0] == "/proc/self/exe" && os.Args[1] == "launch")
	// A switch-root from an initrd hands PID 1 a umask of 0, and every step, helper, and service inherits
	// the init's. No mode that the init states holds a bit of 022.
	syscall.Umask(0o022)
	if isInit && len(os.Args) == 2 && os.Args[0] == executeNewInitName {
		// The new program of a switch_root step starts under the flag, which PID 1 cannot pass on itself.
		if errno := setMDWE(refuseExecGain); errno != 0 {
			logLine("failed", fmt.Sprintf("PR_SET_MDWE: %v", errno))
		} else {
			logLine("failed", fmt.Sprintf("executing %s: %v", os.Args[1], syscall.Exec(os.Args[1], []string{os.Args[1]}, []string{pathAssignment})))
		}
		stop(syscall.LINUX_REBOOT_CMD_RESTART)
	}
	isRun := os.Getpid() != 1 && len(os.Args) == 4 && os.Args[1] == "run"
	// PID 1 or a run sets the flag on itself alone, so that each launch image decides its own process's. The call
	// comes ahead of every system call filter that the init installs.
	if isInit || isRun {
		errno := setMDWE(refuseExecGain | noInherit)
		// The kernel answers EPERM where an outer parent's flag holds the process already.
		inherited, err := inheritedMDWE()
		if errno != 0 && (errno != syscall.EPERM || err != nil || !inherited) && isInit {
			logLine("failed", fmt.Sprintf("refusing writable and executable memory: %v", errno))
			stop(syscall.LINUX_REBOOT_CMD_RESTART)
		}
	}
	// The call is landlock_create_ruleset with LANDLOCK_CREATE_RULESET_VERSION. Version 6, which Linux
	// 6.12 added, holds the scopes of the domain that the launch image makes for each process.
	if version, errno := landlockVersion(); (errno != 0 || version < 6) && isInit {
		logLine("failed", fmt.Sprintf("confining signals and abstract sockets, which takes Landlock of Linux 6.12: version %d, %v", version, errno))
		stop(syscall.LINUX_REBOOT_CMD_RESTART)
	}
	// Every process inherits both limits. A descriptor limit of 1024 serves a program that calls select,
	// and one that needs more raises its own up to the hard limit. No process writes a core file.
	if isInit {
		for resource, limit := range map[int]syscall.Rlimit{syscall.RLIMIT_NOFILE: {Cur: 1024, Max: 524288}, syscall.RLIMIT_CORE: {}} {
			if err := syscall.Setrlimit(resource, &limit); err != nil {
				logLine("failed", fmt.Sprintf("setting the resource limit %d: %v", resource, err))
				stop(syscall.LINUX_REBOOT_CMD_RESTART)
			}
		}
	}
	// The kernel and a switch-root name the init by its path, so that image executes itself once under
	// the name execute_again, with the environment that every later image of the init starts with.
	if isInit && (len(os.Args) != 2 || os.Args[0] != "execute_again") {
		logLine("failed", fmt.Sprintf("executing %s again: %v", os.Args[0], syscall.Exec(os.Args[0], []string{"execute_again", "0"}, []string{pathAssignment})))
		stop(syscall.LINUX_REBOOT_CMD_RESTART)
	}
	if isRun {
		cgroupRoot = strings.TrimSuffix(os.Args[3], "/")
		os.Exit(run(os.Args[2]))
	}
	if !isInit {
		err := fmt.Errorf("a process other than PID 1 takes the arguments launch <settings> <command>... or run <configuration> <cgroup>")
		if len(os.Args) > 3 && os.Args[1] == "launch" {
			reportDescriptor := takeReportDescriptor()
			var settings launchSettings
			if err = json.Unmarshal([]byte(os.Args[2]), &settings); err == nil {
				err = launch(settings, os.Args[3:])
			}
			if reportDescriptor != nil {
				syscall.Write(*reportDescriptor, []byte(err.Error()))
			}
			// An image that replaced PID 1 to drop its privileges restarts the machine, as PID 1 would.
			if settings.OpensCommandAlone && os.Getpid() == 1 {
				logLine("failed", err.Error())
				stop(syscall.LINUX_REBOOT_CMD_RESTART)
			}
		}
		fmt.Fprintln(os.Stderr, "launch:", err)
		os.Exit(1)
	}
	if console, err := os.OpenFile("/dev/console", os.O_WRONLY, 0); err == nil {
		logOutput = console
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT, syscall.SIGUSR1)
	go waitForEveryChild()
	err := load("/etc/confined.json")
	// Go's runtime adds GOTRACEBACK=none to the environment of an image that a secure exec started, as an
	// exec into another SELinux domain is, so the image states its environment again.
	name, value, _ := strings.Cut(pathAssignment, "=")
	os.Clearenv()
	os.Setenv(name, value)
	first, _ := strconv.Atoi(os.Args[1])
	// The settings precede the first command that this image runs. The lock on modules follows the last
	// step, and so do a second write of the core pattern, which a step's command can have changed, and the
	// empty kernel.modprobe.
	settingsWritten := false
	for index := first; err == nil && index < len(loaded.Steps); index++ {
		if len(loaded.Steps[index].RunCommand) > 0 && !settingsWritten {
			settingsWritten = true
			err = writeKernelSettings(kernelSettings)
		}
		if err == nil {
			err = perform(index, loaded.Steps[index])
		}
		if err != nil {
			err = fmt.Errorf("step %d: %w", index, err)
		}
	}
	if err == nil && !settingsWritten {
		err = writeKernelSettings(kernelSettings)
	}
	if err == nil {
		err = writeKernelSettings([]kernelSetting{corePattern, {name: "kernel.modprobe"}, {name: "kernel.modules_disabled", value: "1"}})
	}
	if err != nil {
		logLine("failed", err.Error())
		stop(syscall.LINUX_REBOOT_CMD_RESTART)
	}
	// A cgroup holds the files of a controller only once its parent's cgroup.subtree_control names it.
	if len(loaded.Services) > 0 {
		// The kernel refuses to move its own threads, which run only in the cgroup of a whole machine.
		processes, _ := os.ReadFile("/sys/fs/cgroup/cgroup.procs")
		if err := enableControllers(cgroupRoot, append(strings.Fields(string(processes)), "1")); err != nil {
			logLine("failed", "enabling the cgroup controllers: "+err.Error())
			stop(syscall.LINUX_REBOOT_CMD_RESTART)
		}
	}
	// Under hidepid=ptraceable, /proc shows a process only the processes it may trace, and a Landlock domain
	// keeps a service from tracing outside it, whatever capabilities it holds.
	if len(loaded.Services) > 0 {
		if err := syscall.Mount("proc", "/proc", "proc", syscall.MS_REMOUNT|syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, "hidepid=ptraceable"); err != nil {
			logLine("failed", "hiding other processes in /proc: "+err.Error())
			stop(syscall.LINUX_REBOOT_CMD_RESTART)
		}
	}
	if len(loaded.Services) > 0 && inUserNamespace() {
		logLine("metadata block", "passed over, because the kernel keeps BPF programs from a user namespace")
	}
	// The filter attaches before the first service, so no service takes a packet ahead of it.
	if loaded.PacketFilter != nil {
		filter, err := attachPacketFilter(loaded)
		if err != nil {
			logLine("failed", "packet filter: "+err.Error())
			stop(syscall.LINUX_REBOOT_CMD_RESTART)
		}
		attachedFilter = filter
		go logDrops(filter, loaded.Services)
	}
	if err := attachDestinationFilter(loaded); err != nil {
		logLine("failed", err.Error())
		stop(syscall.LINUX_REBOOT_CMD_RESTART)
	}
	if err := makeNetworkNamespaces(loaded.NetworkNamespaces); err != nil {
		logLine("failed", err.Error())
		stop(syscall.LINUX_REBOOT_CMD_RESTART)
	}
	allStarted := make(chan struct{})
	go func() {
		for _, configuredService := range loaded.Services {
			started := make(chan error, 1)
			go supervise(configuredService, started)
			err := <-started
			// An init that drops its privileges starts each service once, so every failed start counts.
			if err != nil && (configuredService.Wait || loaded.DropPrivileges != nil) {
				logLine("failed", configuredService.Name+": "+err.Error())
				signals <- syscall.SIGTERM
				return
			}
			if err != nil {
				logLine(configuredService.Name, "the first start failed: "+err.Error())
			}
		}
		logLine("services", "all started")
		if loaded.DropPrivileges != nil {
			close(allStarted)
		}
	}()
	select {
	case received := <-signals:
		if received == syscall.SIGUSR1 {
			logLine("signal", "SIGUSR1 powers the machine off")
			stop(syscall.LINUX_REBOOT_CMD_POWER_OFF)
		}
		stop(syscall.LINUX_REBOOT_CMD_RESTART)
	case <-allStarted:
	}
	// waitForEveryChild waits under this lock, which stays held, so the subreaper receives each child that ends from here on.
	waitStatusChannelsLock.Lock()
	// The expired deadline ends each log copier after the lines it has read, and the subreaper reads the rest.
	for output := range outputs {
		output.SetReadDeadline(time.Now())
	}
	logCopiers.Wait()
	own, err := os.Executable()
	command := []string{filepath.Join(filepath.Dir(own), "subreaper")}
	for pid, name := range childrenThatEndInitWhenExited {
		if _, running := waitStatusChannels[pid]; !running {
			err = fmt.Errorf("%s ended before the init dropped its privileges", name)
		}
		command = append(command, "child:"+strconv.Itoa(pid)+":"+name)
	}
	for output, copied := range outputs {
		// A duplicate descriptor stays open across the exec, which closes the descriptor of output.
		descriptor, failure := syscall.Dup(int(output.Fd()))
		if failure != nil {
			err = failure
		}
		command = append(command, "output:"+strconv.Itoa(descriptor)+":"+copied.name)
	}
	if err == nil && logOutput != os.Stderr {
		err = syscall.Dup3(int(logOutput.Fd()), 2, 0)
	}
	if err == nil {
		// The subreaper starts through a launch image too, which sets the flag that PID 1 keeps to itself.
		command, _ = throughLaunch(command, nil, launchSettings{userAndGroup: loaded.DropPrivileges.userAndGroup, OpensCommandAlone: true,
			confinement: emptyLists(loaded.DropPrivileges.AllowedSystemCalls)}, nil, nil)
		err = syscall.Exec(command[0], command, os.Environ())
	}
	logLine("failed", err.Error())
	// stop takes the lock itself.
	waitStatusChannelsLock.Unlock()
	stop(syscall.LINUX_REBOOT_CMD_RESTART)
}
