package main

import (
	"encoding/binary"
	"net"
	"testing"
)

var transaction, hardware = []byte{1, 2, 3, 4}, net.HardwareAddr{2, 0, 0, 0, 0, 1}

// answerPacket returns an offer of 192.0.2.7 from the server 192.0.2.1 behind an IPv4 header of 20 bytes
// plus the added ones.
func answerPacket(addedHeader int, options ...byte) []byte {
	dhcpMessage := make([]byte, 240)
	dhcpMessage[0] = 2
	copy(dhcpMessage[4:8], transaction)
	copy(dhcpMessage[16:20], []byte{192, 0, 2, 7})
	copy(dhcpMessage[28:34], hardware)
	dhcpMessage = append(dhcpMessage, options...)
	packet := make([]byte, 20+addedHeader+8)
	packet[0], packet[9] = byte(0x40+(20+addedHeader)/4), 17
	binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)+len(dhcpMessage)))
	binary.BigEndian.PutUint16(packet[20+addedHeader+2:], 68)
	binary.BigEndian.PutUint16(packet[20+addedHeader+4:], uint16(8+len(dhcpMessage)))
	return append(packet, dhcpMessage...)
}

func TestAnswerLease(t *testing.T) {
	offered := []byte{optionType, 1, offer, 0, optionServer, 4, 192, 0, 2, 1, optionEnd}
	for _, addedHeader := range []int{0, 40} {
		found, answered := answerLease(answerPacket(addedHeader, offered...), transaction, hardware, offer)
		if !answered || found.address.String() != "192.0.2.7" || found.server.String() != "192.0.2.1" {
			t.Errorf("an offer behind a header of %d bytes gave %v %v", 20+addedHeader, found, answered)
		}
	}
	whole := answerPacket(0, offered...)
	longerThanReceived, shorterUDP := append([]byte{}, whole...), append([]byte{}, whole...)
	binary.BigEndian.PutUint16(longerThanReceived[2:], uint16(len(whole)+1))
	binary.BigEndian.PutUint16(shorterUDP[24:], uint16(len(whole)-21))
	for name, packet := range map[string][]byte{
		"28 bytes that state a header of 60":                 {0x4f, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 67, 0, 68, 0, 8, 0, 0},
		"a header of 16 bytes":                               append([]byte{0x44}, whole[1:]...),
		"a total length beyond the received bytes":           longerThanReceived,
		"a UDP length other than the rest of the packet":     shorterUDP,
		"an option that states more bytes than follow":       answerPacket(0, optionType, 1, offer, optionServer, 9, 192, 0, 2, 1),
		"a server option of 3 bytes":                         answerPacket(0, optionType, 1, offer, optionServer, 3, 192, 0, 2, optionEnd),
		"an acknowledgment where an offer answers":           answerPacket(0, optionType, 1, acknowledge, optionServer, 4, 192, 0, 2, 1, optionEnd),
		"a message that ends ahead of the options' first":    whole[:len(whole)-len(offered)-1],
		"a packet of 19 bytes":                               whole[:19],
		"a message without the first byte behind its header": whole[:28],
	} {
		if found, answered := answerLease(packet, transaction, hardware, offer); answered {
			t.Errorf("%s gave the lease %v", name, found)
		}
	}
}

func FuzzAnswerLease(fuzzing *testing.F) {
	fuzzing.Add(answerPacket(0, optionType, 1, offer, optionServer, 4, 192, 0, 2, 1, optionEnd))
	fuzzing.Add(answerPacket(40, optionType, 1, offer, 0, 0, optionMask, 4, 255, 255, 255, 0, optionServer, 4, 192, 0, 2, 1))
	fuzzing.Add([]byte{0x4f, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 67, 0, 68, 0, 8, 0, 0})
	fuzzing.Fuzz(func(t *testing.T, packet []byte) {
		found, answered := answerLease(packet, transaction, hardware, offer)
		if answered && (len(found.address) != 4 || len(found.server) != 4 || len(packet) < 20+8+240+9) {
			t.Errorf("%x gave the lease %v", packet, found)
		}
	})
}
