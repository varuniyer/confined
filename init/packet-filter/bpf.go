package packetfilter

import (
	"bytes"
	"fmt"
	"syscall"
	"unsafe"
)

// These constants are the bpf system call's commands, as linux/bpf.h defines them.
const (
	createMap     = 0
	lookupEntry   = 1
	updateEntry   = 2
	deleteEntry   = 3
	loadProgram   = 5
	attachProgram = 8
	testProgram   = 10
	createLink    = 28
)

// cgroupSKBProgram is BPF_PROG_TYPE_CGROUP_SKB.
const cgroupSKBProgram = 8

const (
	hashMap    = 1
	arrayMap   = 2
	lruHashMap = 9
)

// callBPF passes the kernel the members of a command in union bpf_attr, which the caller's attributes mirror. An
// address is an unsafe.Pointer member there, 8 bytes like the kernel's __aligned_u64, so Go follows the buffer
// when a stack moves.
func callBPF(command int, attributes unsafe.Pointer, size uintptr) (int, error) {
	result, _, errno := syscall.Syscall(bpfNumber, uintptr(command), uintptr(attributes), size)
	if errno != 0 {
		return 0, errno
	}
	return int(result), nil
}

// The flags are the map_flags member.
func newMap(mapLayout, keySize, valueSize, entryLimit, flags int) (int, error) {
	attributes := [5]uint32{uint32(mapLayout), uint32(keySize), uint32(valueSize), uint32(entryLimit), uint32(flags)}
	return callBPF(createMap, unsafe.Pointer(&attributes), unsafe.Sizeof(attributes))
}

// onEntry runs a command that reads or writes the value of the key.
func onEntry(command, descriptor int, key, value []byte) error {
	attributes := struct {
		descriptor uint32
		key, value unsafe.Pointer
		flags      uint64
	}{descriptor: uint32(descriptor), key: unsafe.Pointer(&key[0]), value: unsafe.Pointer(&value[0])}
	_, err := callBPF(command, unsafe.Pointer(&attributes), unsafe.Sizeof(attributes))
	return err
}

func remove(descriptor int, key []byte) error {
	attributes := struct {
		descriptor uint32
		key        unsafe.Pointer
	}{uint32(descriptor), unsafe.Pointer(&key[0])}
	_, err := callBPF(deleteEntry, unsafe.Pointer(&attributes), unsafe.Sizeof(attributes))
	return err
}

// load returns the descriptor of a program that the kernel's verifier accepted. The helpers that the
// programs call accept any license, and a refusal carries the verifier's log. A program of a socket address takes
// the attach type that it is loaded for.
func load(programClass int, instructions []byte, expectedAttachType int) (int, error) {
	license, log := []byte("MIT\x00"), []byte(nil)
	for {
		// The 28 bytes hold kern_version, prog_flags, prog_name, and prog_ifindex, which stay 0.
		attributes := struct {
			programClass, instructionCount uint32
			instructions, license          unsafe.Pointer
			logLevel, logSize              uint32
			log                            unsafe.Pointer
			_                              [28]byte
			expectedAttachType             uint32
		}{programClass: uint32(programClass), instructionCount: uint32(len(instructions) / 8), instructions: unsafe.Pointer(&instructions[0]),
			license: unsafe.Pointer(&license[0]), expectedAttachType: uint32(expectedAttachType)}
		if log != nil {
			attributes.logLevel, attributes.logSize, attributes.log = 1, uint32(len(log)), unsafe.Pointer(&log[0])
		}
		descriptor, err := callBPF(loadProgram, unsafe.Pointer(&attributes), unsafe.Sizeof(attributes))
		if err == nil {
			return descriptor, nil
		}
		if log != nil {
			text, _, _ := bytes.Cut(log, []byte{0})
			return 0, fmt.Errorf("%w: %s", err, text)
		}
		log = make([]byte, 1<<20)
	}
}

// link attaches a program to an interface's index or to a cgroup's descriptor for as long as the link's
// descriptor stays open.
func link(loaded, target, attachPoint int) (int, error) {
	attributes := [4]uint32{uint32(loaded), uint32(target), uint32(attachPoint)}
	return callBPF(createLink, unsafe.Pointer(&attributes), unsafe.Sizeof(attributes))
}
