package main

import (
	"encoding/binary"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// A schedulingCall changes the priority or scheduling of the thread that an argument names, 0 for the caller. With
// processForm, its first argument selects a thread, a process group, or a user, and the second one names it.
type schedulingCall struct {
	numbers     map[uint32]uint32
	processForm *uint32
}

// processFormValue points at PRIO_PROCESS for setpriority and at IOPRIO_WHO_PROCESS for ioprio_set.
func processFormValue(which uint32) *uint32 { return &which }

var schedulingCalls = []schedulingCall{
	{onEach(141, 140), processFormValue(0)}, // setpriority
	{onEach(251, 30), processFormValue(1)},  // ioprio_set
	{numbers: onEach(203, 122)},             // sched_setaffinity
	{numbers: onEach(144, 119)},             // sched_setscheduler
	{numbers: onEach(142, 118)},             // sched_setparam
	{numbers: onEach(314, 274)},             // sched_setattr
}

// targetArgument is the index of the argument that names the thread.
func (call schedulingCall) targetArgument() int {
	if call.processForm != nil {
		return 1
	}
	return 0
}

// schedulingRules passes each scheduling call on the caller, named by 0 or by ownThread, refuses the group and
// user forms, and returns the action for a call on another thread.
func schedulingRules(callNumbers architectureNumbers, ownThread, action uint32) (rules []syscall.SockFilter) {
	for _, call := range schedulingCalls {
		var instructions []syscall.SockFilter
		if call.processForm != nil {
			instructions = []syscall.SockFilter{{Code: loadWord, K: 16}, {Code: jumpEqual, Jt: 1, K: *call.processForm}, refuse}
		}
		// The kernel reads each thread number from the low word of its argument.
		instructions = append(instructions, syscall.SockFilter{Code: loadWord, K: uint32(16 + 8*call.targetArgument())},
			syscall.SockFilter{Code: jumpEqual, Jt: 1, K: 0}, syscall.SockFilter{Code: jumpEqual, Jf: 1, K: ownThread},
			allow, syscall.SockFilter{Code: returnValue, K: action})
		rules = append(rules, syscall.SockFilter{Code: jumpEqual, Jf: uint8(len(instructions)), K: call.numbers[callNumbers.architecture]})
		rules = append(rules, instructions...)
	}
	return rules
}

// limitsScheduling reports whether other_process_scheduling_block stands for the process.
func (settings defaultSettings) limitsScheduling() bool {
	return !settings.disabled(otherProcessSchedulingBlockDefault)
}

// notifiesScheduling reports whether PID 1 judges the scheduling calls of the process, which takes a cgroup of
// its own to compare.
func (settings launchSettings) notifiesScheduling() bool {
	return settings.limitsScheduling() && settings.Cgroup != nil
}

// filterNotifiedCalls installs one filter for the listens and the scheduling calls. Without a socket for
// notifications, or inside a filter that has a listener, a process schedules only itself and the thread that
// becomes its command.
func filterNotifiedCalls(settings *launchSettings, callNumbers architectureNumbers) error {
	if descriptor := settings.NotificationDescriptor; descriptor != nil {
		var rules []syscall.SockFilter
		if notifiesListens(settings.confinement) {
			rules = listenRules(callNumbers)
		}
		notifiesScheduling := settings.notifiesScheduling()
		if notifiesScheduling {
			rules = append(rules, schedulingRules(callNumbers, 0, seccompRetUserNotif)...)
		}
		switch err := sendListener(*descriptor, stackedFilter(callNumbers, rules...)); {
		case err == syscall.EBUSY:
			syscall.Close(*descriptor)
			settings.NotificationDescriptor = nil
		case err != nil || notifiesScheduling:
			return err
		}
	}
	if !settings.limitsScheduling() {
		return nil
	}
	// The exec keeps the number of the process, which the command's first thread takes.
	return installFilter(stackedFilter(callNumbers, schedulingRules(callNumbers, uint32(os.Getpid()), failWith|uint32(syscall.EPERM))...))
}

// answerScheduling continues a scheduling call whose thread is in the caller's cgroup. The arguments are
// registers, which the caller leaves as they are while it waits.
func answerScheduling(notification [80]byte) (continues bool) {
	number := binary.NativeEndian.Uint32(notification[16:])
	index := slices.IndexFunc(schedulingCalls, func(call schedulingCall) bool {
		return call.numbers[systemCallNumbers[runtime.GOARCH].architecture] == number
	})
	if index < 0 {
		return false
	}
	// The six arguments of a seccomp_notif start at offset 32.
	target := uint32(binary.NativeEndian.Uint64(notification[32+8*schedulingCalls[index].targetArgument():]))
	return sharesCgroup(binary.NativeEndian.Uint32(notification[8:]), target)
}

// sharesCgroup reports whether the number, in the caller's PID namespace, names a thread of the caller's cgroup.
func sharesCgroup(caller, target uint32) bool {
	cgroupAndNamespace := func(thread string) (cgroup, namespace string) {
		content, _ := os.ReadFile("/proc/" + thread + "/cgroup")
		namespace, _ = os.Readlink("/proc/" + thread + "/ns/pid")
		return strings.TrimSpace(string(content)), namespace
	}
	cgroup, namespace := cgroupAndNamespace(strconv.FormatUint(uint64(caller), 10))
	_, own := cgroupAndNamespace("self")
	path, unified := strings.CutPrefix(cgroup, "0::")
	if !unified || namespace == "" {
		return false
	}
	number := strconv.FormatUint(uint64(target), 10)
	if namespace == own {
		targetCgroup, _ := cgroupAndNamespace(number)
		return targetCgroup == cgroup
	}
	// A PID namespace of the caller's own numbers each thread anew. The last number of NSpid is that one.
	threads, _ := os.ReadFile("/sys/fs/cgroup" + path + "/cgroup.threads")
	for _, thread := range strings.Fields(string(threads)) {
		if _, threadNamespace := cgroupAndNamespace(thread); threadNamespace != namespace {
			continue
		}
		status, _ := os.ReadFile("/proc/" + thread + "/status")
		_, rest, _ := strings.Cut(string(status), "\nNSpid:")
		line, _, _ := strings.Cut(rest, "\n")
		if numbers := strings.Fields(line); len(numbers) > 0 && numbers[len(numbers)-1] == number {
			return true
		}
	}
	return false
}
