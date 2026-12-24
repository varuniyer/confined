package main

// A refusedCall is a call that the default filter refuses a process without a capability of the bit set
// permittedBy. numbers holds the call's number under the seccomp value of each architecture that has the call.
type refusedCall struct {
	name        string
	numbers     map[uint32]uint32
	permittedBy uint64
}

func onEach(amd64, arm64 uint32) map[uint32]uint32 {
	numbers := onAMD64(amd64)
	numbers[systemCallNumbers["arm64"].architecture] = arm64
	return numbers
}

func onAMD64(number uint32) map[uint32]uint32 {
	return map[uint32]uint32{systemCallNumbers["amd64"].architecture: number}
}

// A process that holds CAP_SYS_ADMIN also unshares namespaces under the default filter.
var sysAdmin = listedCapabilities(&[]string{"CAP_SYS_ADMIN"})

// The list follows the calls that Podman's default profile refuses, without ptrace and process_vm_readv.
var refusedCalls = []refusedCall{
	{"add_key", onEach(248, 217), 0}, {"keyctl", onEach(250, 219), 0}, {"request_key", onEach(249, 218), 0},
	{"io_uring_setup", onEach(425, 425), 0}, {"io_uring_enter", onEach(426, 426), 0}, {"io_uring_register", onEach(427, 427), 0},
	{"userfaultfd", onEach(323, 282), 0}, {"lookup_dcookie", onEach(212, 18), 0}, {"nfsservctl", onEach(180, 42), 0}, {"uselib", onAMD64(134), 0},
	{"sysfs", onAMD64(139), 0}, {"_sysctl", onAMD64(156), 0}, {"ustat", onAMD64(136), 0}, {"create_module", onAMD64(174), 0},
	{"get_kernel_syms", onAMD64(177), 0}, {"query_module", onAMD64(178), 0}, {"kcmp", onEach(312, 272), 0},
	{"mount", onEach(165, 40), sysAdmin}, {"umount2", onEach(166, 39), sysAdmin}, {"pivot_root", onEach(155, 41), sysAdmin},
	{"swapon", onEach(167, 224), sysAdmin}, {"swapoff", onEach(168, 225), sysAdmin}, {"sethostname", onEach(170, 161), sysAdmin},
	{"setdomainname", onEach(171, 162), sysAdmin}, {"quotactl", onEach(179, 60), sysAdmin}, {"quotactl_fd", onEach(443, 443), sysAdmin},
	{"fanotify_init", onEach(300, 262), sysAdmin}, {"open_tree", onEach(428, 428), sysAdmin}, {"open_tree_attr", onEach(467, 467), sysAdmin},
	{"move_mount", onEach(429, 429), sysAdmin}, {"fsopen", onEach(430, 430), sysAdmin}, {"fsconfig", onEach(431, 431), sysAdmin},
	{"fsmount", onEach(432, 432), sysAdmin}, {"fspick", onEach(433, 433), sysAdmin}, {"mount_setattr", onEach(442, 442), sysAdmin},
	{"chroot", onEach(161, 51), listedCapabilities(&[]string{"CAP_SYS_CHROOT"})}, {"reboot", onEach(169, 142), listedCapabilities(&[]string{"CAP_SYS_BOOT"})}, {"kexec_load", onEach(246, 104), listedCapabilities(&[]string{"CAP_SYS_BOOT"})},
	{"kexec_file_load", onEach(320, 294), listedCapabilities(&[]string{"CAP_SYS_BOOT"})}, {"init_module", onEach(175, 105), listedCapabilities(&[]string{"CAP_SYS_MODULE"})}, {"finit_module", onEach(313, 273), listedCapabilities(&[]string{"CAP_SYS_MODULE"})},
	{"delete_module", onEach(176, 106), listedCapabilities(&[]string{"CAP_SYS_MODULE"})}, {"settimeofday", onEach(164, 170), listedCapabilities(&[]string{"CAP_SYS_TIME"})}, {"clock_settime", onEach(227, 112), listedCapabilities(&[]string{"CAP_SYS_TIME"})},
	{"iopl", onAMD64(172), listedCapabilities(&[]string{"CAP_SYS_RAWIO"})}, {"ioperm", onAMD64(173), listedCapabilities(&[]string{"CAP_SYS_RAWIO"})}, {"acct", onEach(163, 89), listedCapabilities(&[]string{"CAP_SYS_PACCT"})},
	{"bpf", onEach(321, 280), listedCapabilities(&[]string{"CAP_BPF", "CAP_SYS_ADMIN"})}, {"perf_event_open", onEach(298, 241), listedCapabilities(&[]string{"CAP_PERFMON", "CAP_SYS_ADMIN"})},
	{"open_by_handle_at", onEach(304, 265), listedCapabilities(&[]string{"CAP_DAC_READ_SEARCH"})}, {"mbind", onEach(237, 235), listedCapabilities(&[]string{"CAP_SYS_NICE"})}, {"set_mempolicy", onEach(238, 237), listedCapabilities(&[]string{"CAP_SYS_NICE"})},
	{"get_mempolicy", onEach(239, 236), listedCapabilities(&[]string{"CAP_SYS_NICE"})}, {"move_pages", onEach(279, 239), listedCapabilities(&[]string{"CAP_SYS_NICE"})}, {"syslog", onEach(103, 116), listedCapabilities(&[]string{"CAP_SYSLOG"})},
	{"vhangup", onEach(153, 58), listedCapabilities(&[]string{"CAP_SYS_TTY_CONFIG"})},
}

// highestSystemCall is the number of rseq_slice_yield.
const highestSystemCall = 471
