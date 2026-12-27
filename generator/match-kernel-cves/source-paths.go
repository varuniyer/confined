package main

// Reaching a row's code takes every set member of its access and one entry of each list. sockets are entries of
// allowed_sockets or of tableSockets, device is a path prefix, unlike a whole entry of devices, and anyIoctl stands for any ioctl request.
type access struct {
	calls        []string
	sockets      []string
	capabilities []string
	filesystem   *string
	device       *string
	ioctls       []uint32
	anyIoctl     bool
}

// A row covers the files under prefix, or directly in it for a final "*", and the longest prefix wins. blocked is
// the init setting that keeps every service out, and buildOption the kernel symbol, without CONFIG_, of the code.
type row struct {
	prefix       string
	buildOption  *string
	everyProcess bool
	blocked      *string
	access       *access
}

// tableSockets are names that the table gives to groups of sockets, which allowed_sockets lacks.
var tableSockets = []string{"netlink:", "other", "vsock", "alg"}

var (
	ipSockets  = []string{"tcp4", "tcp6", "udp4", "udp6"}
	tcpSockets = []string{"tcp4", "tcp6"}
	netAdmin   = []string{"CAP_NET_ADMIN"}
	// netfilterSockets are those that set up netfilter rules or send packets through them.
	netfilterSockets = append([]string{"netlink:netfilter"}, ipSockets...)
)

func everyProcessRow(prefix string, buildOption *string) row {
	return row{prefix: prefix, buildOption: buildOption, everyProcess: true}
}

func blockedRow(prefix string, buildOption *string, setting string) row {
	return row{prefix: prefix, buildOption: buildOption, blocked: &setting}
}

func accessRow(prefix string, buildOption *string, needed access) row {
	return row{prefix: prefix, buildOption: buildOption, access: &needed}
}

func builtRow(prefix string, buildOption *string) row {
	return row{prefix: prefix, buildOption: buildOption}
}

var rows = []row{
	// Scheduling, memory, signals, time, and file system calls run for every process, as do the root file
	// system, the block layer under it, and the handling of every packet. A file directly in fs/ is in the VFS.
	everyProcessRow("kernel/sched/", nil), everyProcessRow("kernel/signal.c", nil), everyProcessRow("kernel/fork.c", nil), everyProcessRow("kernel/exit.c", nil),
	everyProcessRow("kernel/time/", nil), everyProcessRow("kernel/locking/", nil), everyProcessRow("kernel/rcu/", nil), everyProcessRow("kernel/entry/", nil),
	everyProcessRow("kernel/seccomp.c", new("SECCOMP")), everyProcessRow("kernel/bpf/core.c", new("BPF")),
	everyProcessRow("mm/", nil), everyProcessRow("lib/", nil), everyProcessRow("block/", new("BLOCK")), everyProcessRow("fs/*", nil),
	everyProcessRow("arch/arm64/kernel/", new("ARM64")), everyProcessRow("arch/arm64/mm/", new("ARM64")),
	everyProcessRow("arch/x86/kernel/", new("X86")), everyProcessRow("arch/x86/mm/", new("X86")), everyProcessRow("arch/x86/entry/", new("X86")),
	everyProcessRow("fs/erofs/", new("EROFS_FS")), everyProcessRow("fs/overlayfs/", new("OVERLAY_FS")),
	everyProcessRow("drivers/md/dm", new("BLK_DEV_DM")), everyProcessRow("drivers/nvme/host/", new("NVME_CORE")),
	everyProcessRow("net/core/", new("NET")), everyProcessRow("net/ipv4/ip_", new("INET")), everyProcessRow("net/ipv6/ip6_", new("IPV6")),
	everyProcessRow("drivers/net/ethernet/amazon/", new("ENA_ETHERNET")),
	// Each service's private /dev holds pseudo-terminals of its own.
	everyProcessRow("drivers/tty/", new("TTY")),

	// The init writes these sysctls before its first service, from the kernelSettings of its main package. Each row
	// repeats its sysctl, which TestTableRepeatsTheInitsValues compares with the init's source.
	blockedRow("io_uring/", new("IO_URING"), "kernel.io_uring_disabled=2"),
	blockedRow("kernel/user_namespace.c", new("USER_NS"), "user.max_user_namespaces=0"),
	blockedRow("net/mptcp/", new("MPTCP"), "net.mptcp.enabled=0"),
	blockedRow("kernel/kexec", new("KEXEC_CORE"), "kernel.kexec_load_disabled=1"),

	// Each of these is entered through system calls of its own.
	accessRow("kernel/bpf/", new("BPF_SYSCALL"), access{calls: []string{"bpf"}, capabilities: []string{"CAP_BPF", "CAP_SYS_ADMIN"}}),
	accessRow("kernel/events/", new("PERF_EVENTS"), access{calls: []string{"perf_event_open"}}),
	accessRow("kernel/futex/", new("FUTEX"), access{calls: []string{"futex", "futex_waitv", "futex_wake", "futex_wait", "futex_requeue"}}),
	accessRow("kernel/ptrace.c", nil, access{calls: []string{"ptrace"}}),
	accessRow("security/keys/", new("KEYS"), access{calls: []string{"add_key", "request_key", "keyctl"}}),
	accessRow("mm/userfaultfd.c", new("USERFAULTFD"), access{calls: []string{"userfaultfd"}}),
	accessRow("fs/userfaultfd.c", new("USERFAULTFD"), access{calls: []string{"userfaultfd"}}),
	accessRow("mm/secretmem.c", new("SECRETMEM"), access{calls: []string{"memfd_secret"}}),
	accessRow("fs/aio.c", new("AIO"), access{calls: []string{"io_setup"}}),
	accessRow("fs/splice.c", nil, access{calls: []string{"splice", "tee", "vmsplice", "sendfile", "copy_file_range"}}),
	accessRow("fs/eventpoll.c", new("EPOLL"), access{calls: []string{"epoll_ctl"}}),

	// A packet socket, netfilter, traffic control, and IPsec also need a capability to be set up.
	accessRow("net/unix/", new("UNIX"), access{sockets: []string{"unix"}}),
	accessRow("net/ipv4/", new("INET"), access{sockets: ipSockets}),
	accessRow("net/ipv6/", new("IPV6"), access{sockets: []string{"tcp6", "udp6"}}),
	accessRow("net/ipv4/tcp", new("INET"), access{sockets: tcpSockets}),
	accessRow("net/tls/", new("TLS"), access{sockets: tcpSockets}),
	accessRow("net/ipv4/udp", new("INET"), access{sockets: []string{"udp4", "udp6"}}),
	// "netlink:" matches an allowed_sockets entry that names any one netlink protocol.
	accessRow("net/netlink/", new("NET"), access{sockets: []string{"netlink", "netlink:"}}),
	accessRow("net/netfilter/", new("NETFILTER"), access{sockets: netfilterSockets, capabilities: netAdmin}),
	accessRow("net/ipv4/netfilter/", new("NETFILTER"), access{sockets: netfilterSockets, capabilities: netAdmin}),
	accessRow("net/ipv6/netfilter/", new("NETFILTER"), access{sockets: netfilterSockets, capabilities: netAdmin}),
	accessRow("net/sched/", new("NET_SCHED"), access{sockets: []string{"netlink:route"}, capabilities: netAdmin}),
	accessRow("net/xfrm/", new("XFRM"), access{sockets: append([]string{"netlink:xfrm"}, ipSockets...), capabilities: netAdmin}),
	accessRow("net/packet/", new("PACKET"), access{sockets: []string{"packet:ipv4"}, capabilities: []string{"CAP_NET_RAW"}}),
	accessRow("net/vmw_vsock/", new("VSOCKETS"), access{sockets: []string{"vsock"}}),
	accessRow("crypto/af_alg.c", new("CRYPTO_USER_API"), access{sockets: []string{"alg"}}),
	accessRow("crypto/algif_", new("CRYPTO_USER_API"), access{sockets: []string{"alg"}}),
	accessRow("net/bluetooth/", new("BT"), access{sockets: []string{"other"}}),
	accessRow("net/sctp/", new("IP_SCTP"), access{sockets: []string{"other"}}),
	accessRow("net/smc/", new("SMC"), access{sockets: []string{"other"}}),
	accessRow("net/tipc/", new("TIPC"), access{sockets: []string{"other"}}),
	accessRow("net/rds/", new("RDS"), access{sockets: []string{"other"}}),
	accessRow("net/can/", new("CAN"), access{sockets: []string{"other"}}),
	accessRow("net/nfc/", new("NFC"), access{sockets: []string{"other"}}),
	accessRow("net/rxrpc/", new("AF_RXRPC"), access{sockets: []string{"other"}}),
	accessRow("net/xdp/", new("XDP_SOCKETS"), access{sockets: []string{"other"}}),

	accessRow("fs/ext4/", new("EXT4_FS"), access{filesystem: new("ext4")}),
	accessRow("fs/jbd2/", new("JBD2"), access{filesystem: new("ext4")}),
	accessRow("fs/fat/", new("FAT_FS"), access{filesystem: new("vfat")}),
	accessRow("fs/efivarfs/", new("EFIVAR_FS"), access{filesystem: new("efivarfs")}),
	accessRow("fs/proc/", new("PROC_FS"), access{filesystem: new("proc")}),
	accessRow("fs/sysfs/", new("SYSFS"), access{filesystem: new("sysfs")}),
	// The number 0x5423 is TIOCSETD, which sets a line discipline.
	accessRow("drivers/tty/n_", new("TTY"), access{ioctls: []uint32{0x5423}}),
	accessRow("drivers/ptp/", new("PTP_1588_CLOCK"), access{device: new("/dev/ptp"), anyIoctl: true}),
	accessRow("drivers/char/tpm/", new("TCG_TPM"), access{device: new("/dev/tpm")}),
	accessRow("drivers/gpu/drm/", new("DRM"), access{device: new("/dev/dri/")}),
	accessRow("drivers/vhost/", new("VHOST"), access{device: new("/dev/vhost")}),
	accessRow("virt/kvm/", new("KVM"), access{device: new("/dev/kvm")}),
	accessRow("sound/", new("SOUND"), access{device: new("/dev/snd/")}),
	accessRow("fs/fuse/", new("FUSE_FS"), access{device: new("/dev/fuse")}),

	// A kernel configuration drops these large areas. In a kernel that has them, the table leaves their callers open.
	builtRow("drivers/gpu/", new("DRM")), builtRow("drivers/usb/", new("USB")), builtRow("drivers/infiniband/", new("INFINIBAND")),
	builtRow("drivers/media/", new("MEDIA_SUPPORT")), builtRow("drivers/scsi/", new("SCSI")), builtRow("drivers/bluetooth/", new("BT")),
	builtRow("drivers/net/wireless/", new("WLAN")), builtRow("net/wireless/", new("CFG80211")), builtRow("net/mac80211/", new("MAC80211")),
	builtRow("fs/smb/client/", new("CIFS")), builtRow("fs/smb/server/", new("SMB_SERVER")), builtRow("fs/nfsd/", new("NFSD")),
	builtRow("fs/nfs/", new("NFS_FS")), builtRow("fs/ceph/", new("CEPH_FS")), builtRow("fs/btrfs/", new("BTRFS_FS")),
	builtRow("fs/xfs/", new("XFS_FS")), builtRow("fs/ocfs2/", new("OCFS2_FS")), builtRow("fs/ntfs3/", new("NTFS3_FS")), builtRow("rust/", new("RUST")),
}

// The configuration symbol of each directory below arch/ whose code an arm64 or amd64 kernel lacks.
var architectureOptions = map[string]string{
	"arm64": "ARM64", "x86": "X86", "arm": "ARM", "s390": "S390", "powerpc": "PPC", "riscv": "RISCV",
	"loongarch": "LOONGARCH", "mips": "MIPS", "parisc": "PARISC", "sparc": "SPARC", "alpha": "ALPHA",
}
