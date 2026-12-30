package main

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// argumentRules maps a call's name to its rules. A call passes where each argument that one rule names passes.
// An argument that a rule leaves out takes any value.
type argumentRules map[string][]map[string][]jsontext.Value

// A allowedArgument is the low word of the argument at index. A mask argument passes where each of its bits is in a
// listed value. Any other argument passes where it equals one.
type allowedArgument struct {
	index      uint32
	mask       bool
	nameStarts []string
}

type allowedCall struct {
	numbers   map[uint32]uint32
	arguments map[string]allowedArgument
}

// The init is a module of its own, which imports nothing of the generator, so a test compares allowedArguments, the
// masks included, with the generator's tables. onEach is in default-filter.go.
var (
	socketOption = map[string]allowedArgument{"level": {1, false, []string{"SOL_", "IPPROTO_"}},
		"optname": {2, false, []string{"SO_", "TCP_", "IP_", "IPV6_"}}}
	prot             = allowedArgument{2, true, []string{"PROT_"}}
	allowedArguments = map[string]allowedCall{
		"prctl":      {onEach(157, 167), map[string]allowedArgument{"option": {0, false, []string{"PR_"}}}},
		"fcntl":      {onEach(72, 25), map[string]allowedArgument{"cmd": {1, false, []string{"F_"}}}},
		"clone":      {onEach(systemCallNumbers["amd64"].clone, systemCallNumbers["arm64"].clone), map[string]allowedArgument{"flags": {0, false, []string{"CLONE_", "SIG"}}}},
		"setsockopt": {onEach(systemCallNumbers["amd64"].setsockopt, systemCallNumbers["arm64"].setsockopt), socketOption},
		"getsockopt": {onEach(55, 209), socketOption},
		"mmap":       {onEach(systemCallNumbers["amd64"].mmap, systemCallNumbers["arm64"].mmap), map[string]allowedArgument{"prot": prot, "flags": {3, true, []string{"MAP_"}}}},
		"mprotect":   {onEach(systemCallNumbers["amd64"].mprotect, systemCallNumbers["arm64"].mprotect), map[string]allowedArgument{"prot": prot}},
		"madvise":    {onEach(28, 233), map[string]allowedArgument{"advice": {2, false, []string{"MADV_"}}}},
	}
)

// argumentValues holds the names that an argument takes beside numbers. amd64 and arm64 share each value.
var argumentValues = map[string]uint32{
	"PR_SET_PDEATHSIG": syscall.PR_SET_PDEATHSIG, "PR_GET_DUMPABLE": syscall.PR_GET_DUMPABLE, "PR_SET_DUMPABLE": syscall.PR_SET_DUMPABLE,
	"PR_SET_KEEPCAPS": syscall.PR_SET_KEEPCAPS, "PR_SET_NAME": syscall.PR_SET_NAME, "PR_GET_NAME": syscall.PR_GET_NAME,
	"PR_CAPBSET_READ": syscall.PR_CAPBSET_READ, "PR_CAPBSET_DROP": syscall.PR_CAPBSET_DROP, "PR_SET_SECCOMP": syscall.PR_SET_SECCOMP,
	"PR_SET_CHILD_SUBREAPER": 36, "PR_SET_NO_NEW_PRIVS": 38, "PR_CAP_AMBIENT": 47, "PR_SET_VMA": 0x53564d41,

	"F_DUPFD": syscall.F_DUPFD, "F_GETFD": syscall.F_GETFD, "F_SETFD": syscall.F_SETFD, "F_GETFL": syscall.F_GETFL,
	"F_SETFL": syscall.F_SETFL, "F_GETLK": syscall.F_GETLK, "F_SETLK": syscall.F_SETLK, "F_SETLKW": syscall.F_SETLKW,
	"F_OFD_GETLK": 36, "F_OFD_SETLK": 37, "F_OFD_SETLKW": 38, "F_DUPFD_CLOEXEC": 1030, "F_ADD_SEALS": 1033, "F_GET_SEALS": 1034,

	"SOL_SOCKET": syscall.SOL_SOCKET, "IPPROTO_IP": syscall.IPPROTO_IP, "IPPROTO_TCP": syscall.IPPROTO_TCP,
	"IPPROTO_UDP": syscall.IPPROTO_UDP, "IPPROTO_IPV6": syscall.IPPROTO_IPV6,
	"SO_REUSEADDR": syscall.SO_REUSEADDR, "SO_REUSEPORT": 15, "SO_TYPE": syscall.SO_TYPE, "SO_ERROR": syscall.SO_ERROR,
	"SO_BROADCAST": syscall.SO_BROADCAST, "SO_SNDBUF": syscall.SO_SNDBUF, "SO_RCVBUF": syscall.SO_RCVBUF,
	"SO_KEEPALIVE": syscall.SO_KEEPALIVE, "SO_LINGER": syscall.SO_LINGER, "SO_BINDTODEVICE": syscall.SO_BINDTODEVICE,
	"SO_DOMAIN": 39, "SO_PROTOCOL": 38, "SO_PEERCRED": syscall.SO_PEERCRED,
	"TCP_NODELAY": syscall.TCP_NODELAY, "TCP_KEEPIDLE": syscall.TCP_KEEPIDLE, "TCP_KEEPINTVL": syscall.TCP_KEEPINTVL,
	"TCP_KEEPCNT": syscall.TCP_KEEPCNT, "TCP_FASTOPEN": 23, "TCP_USER_TIMEOUT": 18,
	"IP_TTL": syscall.IP_TTL, "IPV6_V6ONLY": syscall.IPV6_V6ONLY,

	"PROT_NONE": syscall.PROT_NONE, "PROT_READ": syscall.PROT_READ, "PROT_WRITE": syscall.PROT_WRITE, "PROT_EXEC": syscall.PROT_EXEC,
	"MAP_SHARED": syscall.MAP_SHARED, "MAP_PRIVATE": syscall.MAP_PRIVATE, "MAP_FIXED": syscall.MAP_FIXED, "MAP_ANONYMOUS": syscall.MAP_ANONYMOUS,
	"MAP_GROWSDOWN": syscall.MAP_GROWSDOWN, "MAP_DENYWRITE": syscall.MAP_DENYWRITE, "MAP_NORESERVE": syscall.MAP_NORESERVE,
	"MAP_POPULATE": syscall.MAP_POPULATE, "MAP_STACK": syscall.MAP_STACK, "MAP_FIXED_NOREPLACE": 0x100000,

	"MADV_NORMAL": syscall.MADV_NORMAL, "MADV_RANDOM": syscall.MADV_RANDOM, "MADV_SEQUENTIAL": syscall.MADV_SEQUENTIAL,
	"MADV_WILLNEED": syscall.MADV_WILLNEED, "MADV_DONTNEED": syscall.MADV_DONTNEED, "MADV_FREE": 8, "MADV_HUGEPAGE": syscall.MADV_HUGEPAGE,
	"MADV_NOHUGEPAGE": syscall.MADV_NOHUGEPAGE, "MADV_DONTDUMP": 16, "MADV_COLLAPSE": 25,

	"CLONE_VM": syscall.CLONE_VM, "CLONE_FS": syscall.CLONE_FS, "CLONE_FILES": syscall.CLONE_FILES, "CLONE_SIGHAND": syscall.CLONE_SIGHAND,
	"CLONE_PIDFD": 0x1000, "CLONE_VFORK": syscall.CLONE_VFORK, "CLONE_THREAD": syscall.CLONE_THREAD, "CLONE_SYSVSEM": syscall.CLONE_SYSVSEM,
	"CLONE_SETTLS": syscall.CLONE_SETTLS, "CLONE_PARENT_SETTID": syscall.CLONE_PARENT_SETTID,
	"CLONE_CHILD_CLEARTID": syscall.CLONE_CHILD_CLEARTID, "CLONE_CHILD_SETTID": syscall.CLONE_CHILD_SETTID, "SIGCHLD": uint32(syscall.SIGCHLD),
}

// argumentNumber takes a name of argumentValues only where the name starts as the argument's nameStarts do.
func argumentNumber(argument allowedArgument, value jsontext.Value) (uint32, error) {
	var name string
	if err := jsonv2.Unmarshal(value, &name); err != nil {
		number, err := strconv.ParseUint(string(value), 10, 32)
		if err != nil {
			return 0, fmt.Errorf("%s must be a name or a number of 32 bits", value)
		}
		return uint32(number), nil
	}
	number, known := argumentValues[name]
	if !known || !slices.ContainsFunc(argument.nameStarts, func(nameStart string) bool { return strings.HasPrefix(name, nameStart) }) {
		return 0, fmt.Errorf("unknown value %q, which a number can state", name)
	}
	return number, nil
}

func (rules argumentRules) refusal() error {
	for call, callRules := range rules {
		allowed, known := allowedArguments[call]
		if !known {
			return fmt.Errorf("allowed_arguments limits only %v, and %q takes any argument", slices.Sorted(maps.Keys(allowedArguments)), call)
		}
		if len(callRules) == 0 {
			return fmt.Errorf("allowed_arguments: %s needs one rule or more", call)
		}
		for _, rule := range callRules {
			if len(rule) == 0 {
				return fmt.Errorf("allowed_arguments: a rule of %s is empty", call)
			}
			for name, values := range rule {
				argument, known := allowed.arguments[name]
				if !known {
					return fmt.Errorf("allowed_arguments: the arguments of %s are %v, and %q is another", call, slices.Sorted(maps.Keys(allowed.arguments)), name)
				}
				if len(values) == 0 {
					return fmt.Errorf("allowed_arguments: %s of %s needs one value or more", name, call)
				}
				for _, value := range values {
					if _, err := argumentNumber(argument, value); err != nil {
						return fmt.Errorf("allowed_arguments: %s of %s: %w", name, call, err)
					}
				}
			}
		}
	}
	return nil
}

// filterRules returns the instructions that refuse each allowed call outside its rules, for the filter to run
// ahead of its list. A call that passes goes on with its number loaded. The rules have already passed refusal.
// A jump past a rule is unconditional, with a 32-bit offset. Every other jump spans four instructions at most.
func (rules argumentRules) filterRules(architecture uint32) []syscall.SockFilter {
	// The code 0x05 jumps over K instructions, and the code 0x45 jumps where the word holds a bit of K.
	jump := func(length int) syscall.SockFilter { return syscall.SockFilter{Code: 0x05, K: uint32(length)} }
	var filter []syscall.SockFilter
	for _, call := range slices.Sorted(maps.Keys(rules)) {
		allowed := allowedArguments[call]
		// rest holds the later rules, followed by the instruction that refuses a call which passes no rule.
		rest := []syscall.SockFilter{refuse}
		for _, rule := range slices.Backward(rules[call]) {
			// matched follows the checks built so far, and each check jumps past it where its argument fails.
			matched := []syscall.SockFilter{jump(len(rest))}
			for _, name := range slices.Backward(slices.Sorted(maps.Keys(rule))) {
				argument := allowed.arguments[name]
				var values []uint32
				for _, value := range rule[name] {
					// refusal has checked each value, so the error is nil.
					argumentValue, _ := argumentNumber(argument, value)
					values = append(values, argumentValue)
				}
				check := []syscall.SockFilter{{Code: loadWord, K: 16 + 8*argument.index}}
				if argument.mask {
					var mask uint32
					for _, argumentValue := range values {
						mask |= argumentValue
					}
					check = append(check, syscall.SockFilter{Code: 0x45, Jf: 1, K: ^mask}, jump(len(matched)))
				} else {
					for index, argumentValue := range values {
						// A match skips the later values and the jump of a mismatch.
						check = append(check, syscall.SockFilter{Code: jumpEqual, Jf: 1, K: argumentValue}, jump(2*(len(values)-index-1)+1))
					}
					check = append(check, jump(len(matched)))
				}
				matched = append(check, matched...)
			}
			rest = append(matched, rest...)
		}
		// The launch image's mappings pass ahead of the rules: a prot of 0 or 3 with the flags 34 or 50.
		if call == "mmap" {
			rest = append([]syscall.SockFilter{{Code: loadWord, K: 32}, {Code: jumpEqual, Jt: 1, K: 3}, {Code: jumpEqual, Jf: 4, K: 0},
				{Code: loadWord, K: 40}, {Code: jumpEqual, Jt: 1, K: 34}, {Code: jumpEqual, Jf: 1, K: 50}, jump(len(rest))}, rest...)
		}
		rest = append(rest, syscall.SockFilter{Code: loadWord, K: 0})
		filter = append(filter, syscall.SockFilter{Code: jumpEqual, Jt: 1, K: allowed.numbers[architecture]}, jump(len(rest)))
		filter = append(filter, rest...)
	}
	return filter
}
