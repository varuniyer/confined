package packetfilter

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"runtime"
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

// callBPF passes the kernel a union bpf_attr, whose members lie at the offsets that each caller writes. A
// caller keeps alive each buffer whose address it wrote, because the bytes hide the pointer from Go.
func callBPF(command int, attributes []byte) (int, error) {
	result, _, errno := syscall.Syscall(bpfNumber, uintptr(command), uintptr(unsafe.Pointer(&attributes[0])), uintptr(len(attributes)))
	if errno != 0 {
		return 0, errno
	}
	return int(result), nil
}

func putAddress(attributes []byte, buffer []byte) {
	binary.NativeEndian.PutUint64(attributes, uint64(uintptr(unsafe.Pointer(&buffer[0]))))
}

// The flags are the map_flags member.
func newMap(mapLayout, keySize, valueSize, entryLimit, flags int) (int, error) {
	attributes := make([]byte, 20)
	for index, word := range []int{mapLayout, keySize, valueSize, entryLimit, flags} {
		binary.NativeEndian.PutUint32(attributes[4*index:], uint32(word))
	}
	return callBPF(createMap, attributes)
}

// onEntry runs a command that reads or writes the value of the key.
func onEntry(command, descriptor int, key, value []byte) error {
	attributes := make([]byte, 32)
	binary.NativeEndian.PutUint32(attributes, uint32(descriptor))
	putAddress(attributes[8:], key)
	putAddress(attributes[16:], value)
	_, err := callBPF(command, attributes)
	runtime.KeepAlive(key)
	runtime.KeepAlive(value)
	return err
}

func remove(descriptor int, key []byte) error {
	attributes := make([]byte, 16)
	binary.NativeEndian.PutUint32(attributes, uint32(descriptor))
	putAddress(attributes[8:], key)
	_, err := callBPF(deleteEntry, attributes)
	runtime.KeepAlive(key)
	return err
}

// load returns the descriptor of a program that the kernel's verifier accepted. The helpers that the
// programs call accept any license, and a refusal carries the verifier's log. A program of a socket address takes
// the attach type that it is loaded for.
func load(programClass int, instructions []byte, expectedAttachType int) (int, error) {
	license, log := []byte("MIT\x00"), []byte(nil)
	for {
		attributes := make([]byte, 72)
		binary.NativeEndian.PutUint32(attributes, uint32(programClass))
		binary.NativeEndian.PutUint32(attributes[4:], uint32(len(instructions)/8))
		putAddress(attributes[8:], instructions)
		putAddress(attributes[16:], license)
		binary.NativeEndian.PutUint32(attributes[68:], uint32(expectedAttachType))
		if log != nil {
			binary.NativeEndian.PutUint32(attributes[24:], 1)
			binary.NativeEndian.PutUint32(attributes[28:], uint32(len(log)))
			putAddress(attributes[32:], log)
		}
		descriptor, err := callBPF(loadProgram, attributes)
		runtime.KeepAlive(instructions)
		runtime.KeepAlive(license)
		runtime.KeepAlive(log)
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
	attributes := make([]byte, 16)
	binary.NativeEndian.PutUint32(attributes, uint32(loaded))
	binary.NativeEndian.PutUint32(attributes[4:], uint32(target))
	binary.NativeEndian.PutUint32(attributes[8:], uint32(attachPoint))
	return callBPF(createLink, attributes)
}
