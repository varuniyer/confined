package packetfilter

import "encoding/binary"

// The registers of the eBPF machine. A call takes r1 to r5, answers in r0, and keeps r6 to r9, and r10
// is the end of the stack.
const (
	r0 = iota
	r1
	r2
	r3
	r4
	r5
	r6
	r7
	r8
	r9
	r10
)

// These are operation codes, as linux/bpf.h and linux/bpf_common.h define them.
const (
	loadByte, loadHalf, loadWord, loadDouble   = 0x71, 0x69, 0x61, 0x79
	storeWordImmediate, storeWord, storeDouble = 0x62, 0x63, 0x7b
	storeHalfImmediate                         = 0x6a
	atomicAddDouble                            = 0xdb
	move, moveImmediate, add, addImmediate     = 0xbf, 0xb7, 0x0f, 0x07
	subtract, andImmediate, toBigEndian        = 0x1f, 0x57, 0xdc
	shiftRightImmediate                        = 0x77
	jump, jumpEqualImmediate                   = 0x05, 0x15
	jumpNotEqualImmediate                      = 0x55
	jumpNotEqual                               = 0x5d
	jumpGreater                                = 0x2d
	jumpGreaterImmediate, jumpLessImmediate    = 0x25, 0xa5
	jumpAtLeast                                = 0x3d
	jumpSignedGreaterOrEqualImmediate          = 0x75
	jumpSignedLessOrEqualRegister              = 0xdd
	jumpEqualWordImmediate                     = 0x16
	call, exit, loadImmediate64                = 0x85, 0x95, 0x18
)

// These are the numbers of the helper functions that the programs call.
const (
	mapLookup       = 1
	mapUpdate       = 2
	monotonicTime   = 5
	loadPacketBytes = 26
	socketCgroup    = 79
	setCallbackFlag = 59
)

// An assembler collects a program's instructions and resolves each jump to its label.
type assembler struct {
	code   []byte
	labels map[string]int
	jumps  map[int]string
}

func newAssembler() *assembler {
	return &assembler{labels: map[string]int{}, jumps: map[int]string{}}
}

func (program *assembler) emit(code, destination, source int, offset int16, immediate int32) {
	var instruction [8]byte
	instruction[0], instruction[1] = byte(code), byte(destination|source<<4)
	binary.NativeEndian.PutUint16(instruction[2:], uint16(offset))
	binary.NativeEndian.PutUint32(instruction[4:], uint32(immediate))
	program.code = append(program.code, instruction[:]...)
}

// jumpTo emits a jump whose offset assemble fills in.
func (program *assembler) jumpTo(label string, code, destination, source int, immediate int32) {
	program.jumps[len(program.code)] = label
	program.emit(code, destination, source, 0, immediate)
}

func (program *assembler) label(name string) {
	program.labels[name] = len(program.code)
}

// constant loads a 64-bit value, which takes two instructions.
func (program *assembler) constant(destination int, value uint64) {
	program.emit(loadImmediate64, destination, 0, 0, int32(uint32(value)))
	program.emit(0, 0, 0, 0, int32(uint32(value>>32)))
}

// mapReference loads the map of a descriptor, which source register 1 tells the kernel to look up.
func (program *assembler) mapReference(destination, descriptor int) {
	program.emit(loadImmediate64, destination, 1, 0, int32(descriptor))
	program.emit(0, 0, 0, 0, 0)
}

func (program *assembler) stackAddress(destination int, offset int32) {
	program.emit(move, destination, r10, 0, 0)
	program.emit(addImmediate, destination, 0, 0, offset)
}

// r0 then holds the address of the map's value for the key, or 0 where the map lacks the key.
func (program *assembler) lookupAt(descriptor int, keyOffset int32) {
	program.mapReference(r1, descriptor)
	program.stackAddress(r2, keyOffset)
	program.emit(call, 0, 0, 0, mapLookup)
}

func (program *assembler) updateAt(descriptor int, keyOffset, valueOffset, flags int32) {
	program.mapReference(r1, descriptor)
	program.stackAddress(r2, keyOffset)
	program.stackAddress(r3, valueOffset)
	program.emit(moveImmediate, r4, 0, 0, flags)
	program.emit(call, 0, 0, 0, mapUpdate)
}

func (program *assembler) assemble() []byte {
	for position, label := range program.jumps {
		target, known := program.labels[label]
		if !known {
			panic("no label " + label)
		}
		binary.NativeEndian.PutUint16(program.code[position+2:], uint16((target-position)/8-1))
	}
	return program.code
}
