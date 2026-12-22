// The dhcp-client command leases an IPv4 address for the interface its argument names and keeps the
// lease. The argument "auto" takes the first Ethernet interface.
package main

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

const (
	discover, offer, request, acknowledge                                    = 1, 2, 3, 5
	optionMask, optionRouter, optionResolvers, optionMaximumTransmissionUnit = 1, 3, 6, 26
	optionRequested, optionLease, optionType, optionServer                   = 50, 51, 53, 54
	optionParameters, optionEnd                                              = 55, 255
)

type lease struct {
	address, server net.IP
	options         map[byte][]byte
}

// answerLease returns the lease of an IPv4 packet that holds a DHCP message of the answer's type with the
// transaction and the hardware address.
func answerLease(packet, transaction []byte, hardware net.HardwareAddr, answer byte) (lease, bool) {
	if len(packet) < 20 || packet[0]>>4 != 4 || packet[9] != syscall.IPPROTO_UDP {
		return lease{}, false
	}
	header, total := int(packet[0]&0xf)*4, int(binary.BigEndian.Uint16(packet[2:]))
	if header < 20 || total > len(packet) || header+8+240 > total {
		return lease{}, false
	}
	udpDatagram := packet[header:total]
	if binary.BigEndian.Uint16(udpDatagram[2:]) != 68 || int(binary.BigEndian.Uint16(udpDatagram[4:])) != len(udpDatagram) {
		return lease{}, false
	}
	received := udpDatagram[8:]
	if received[0] != 2 || string(received[4:8]) != string(transaction) || string(received[28:34]) != string(hardware) {
		return lease{}, false
	}
	found := lease{address: net.IP(append([]byte{}, received[16:20]...)), options: map[byte][]byte{}}
	for rest := received[240:]; len(rest) >= 2 && rest[0] != optionEnd; {
		if rest[0] == 0 {
			rest = rest[1:]
			continue
		}
		length := int(rest[1])
		if len(rest) < 2+length {
			return lease{}, false
		}
		found.options[rest[0]] = append([]byte{}, rest[2:2+length]...)
		rest = rest[2+length:]
	}
	if typeOption := found.options[optionType]; len(typeOption) != 1 || typeOption[0] != answer || len(found.options[optionServer]) != 4 {
		return lease{}, false
	}
	found.server = net.IP(found.options[optionServer])
	return found, true
}

// exchange broadcasts one DHCP message from the unconfigured interface and returns the lease of the answer
// that carries its transaction and hardware address.
func exchange(socket int, to *syscall.SockaddrLinklayer, sent, answer byte, hardware net.HardwareAddr, requested, server net.IP) (lease, error) {
	transaction := make([]byte, 4)
	rand.Read(transaction)
	dhcpMessage := make([]byte, 240)
	dhcpMessage[0], dhcpMessage[1], dhcpMessage[2] = 1, 1, 6
	copy(dhcpMessage[4:8], transaction)
	copy(dhcpMessage[28:34], hardware)
	copy(dhcpMessage[236:240], []byte{99, 130, 83, 99})
	dhcpMessage = append(dhcpMessage, optionType, 1, sent)
	if requested != nil {
		dhcpMessage = append(append(dhcpMessage, optionRequested, 4), requested.To4()...)
	}
	if server != nil {
		dhcpMessage = append(append(dhcpMessage, optionServer, 4), server.To4()...)
	}
	dhcpMessage = append(dhcpMessage, optionParameters, 4, optionMask, optionRouter, optionResolvers, optionMaximumTransmissionUnit, optionEnd)
	packet := make([]byte, 28, 28+len(dhcpMessage))
	packet[0], packet[8], packet[9] = 0x45, 64, syscall.IPPROTO_UDP
	binary.BigEndian.PutUint16(packet[2:], uint16(28+len(dhcpMessage)))
	copy(packet[16:20], net.IPv4bcast.To4())
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(packet[i:]))
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(packet[10:], ^uint16(sum))
	binary.BigEndian.PutUint16(packet[20:], 68)
	binary.BigEndian.PutUint16(packet[22:], 67)
	binary.BigEndian.PutUint16(packet[24:], uint16(8+len(dhcpMessage)))
	packet = append(packet, dhcpMessage...)
	buffer := make([]byte, 1500)
	for wait := 2 * time.Second; wait <= 16*time.Second; wait *= 2 {
		if err := syscall.Sendto(socket, packet, 0, to); err != nil {
			return lease{}, err
		}
		for deadline := time.Now().Add(wait); time.Now().Before(deadline); {
			timeout := syscall.NsecToTimeval(int64(time.Until(deadline)) + 1000)
			syscall.SetsockoptTimeval(socket, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &timeout)
			length, _, err := syscall.Recvfrom(socket, buffer, 0)
			if err != nil {
				continue
			}
			if found, answered := answerLease(buffer[:length], transaction, hardware, answer); answered {
				return found, nil
			}
		}
	}
	return lease{}, fmt.Errorf("no answer to DHCP message type %d", sent)
}

func runIPCommand(arguments ...string) error {
	output, err := exec.Command("/usr/sbin/ip", arguments...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("ip %s: %s", strings.Join(arguments, " "), strings.TrimSpace(string(output)))
	}
	return nil
}

func run(name string) error {
	var device *net.Interface
	interfaces, err := net.Interfaces()
	for i := range interfaces {
		if len(interfaces[i].HardwareAddr) == 6 && (name == interfaces[i].Name || name == "auto" && device == nil) {
			device = &interfaces[i]
		}
	}
	if err != nil || device == nil {
		return fmt.Errorf("no Ethernet interface %q: %v", name, err)
	}
	if err := runIPCommand("link", "set", device.Name, "up"); err != nil {
		return err
	}
	// A packet socket sends from an interface without an address and receives the answer that the server
	// sends to the address it offers.
	protocol := uint16(syscall.ETH_P_IP>>8 | syscall.ETH_P_IP<<8&0xff00)
	socket, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM, int(protocol))
	if err != nil {
		return err
	}
	to := &syscall.SockaddrLinklayer{Protocol: protocol, Ifindex: device.Index, Halen: 6, Addr: [8]byte{255, 255, 255, 255, 255, 255}}
	if err := syscall.Bind(socket, to); err != nil {
		return err
	}
	offered, err := exchange(socket, to, discover, offer, device.HardwareAddr, nil, nil)
	if err != nil {
		return err
	}
	requested, server := offered.address, offered.server
	for {
		acknowledgedLease, err := exchange(socket, to, request, acknowledge, device.HardwareAddr, requested, server)
		if err != nil {
			return err
		}
		mask, seconds := acknowledgedLease.options[optionMask], acknowledgedLease.options[optionLease]
		if len(mask) != 4 || len(seconds) != 4 {
			return fmt.Errorf("the lease lacks a subnet mask or a lease time")
		}
		prefix, _ := net.IPMask(mask).Size()
		duration := binary.BigEndian.Uint32(seconds)
		if err := runIPCommand("address", "replace", fmt.Sprintf("%s/%d", acknowledgedLease.address, prefix), "dev", device.Name, "valid_lft", fmt.Sprint(duration), "preferred_lft", fmt.Sprint(duration)); err != nil {
			return err
		}
		if maximumTransmissionUnit := acknowledgedLease.options[optionMaximumTransmissionUnit]; len(maximumTransmissionUnit) == 2 {
			if err := runIPCommand("link", "set", device.Name, "mtu", fmt.Sprint(binary.BigEndian.Uint16(maximumTransmissionUnit))); err != nil {
				return err
			}
		}
		if router := acknowledgedLease.options[optionRouter]; len(router) >= 4 {
			if err := runIPCommand("route", "replace", "default", "via", net.IP(router[:4]).String(), "dev", device.Name); err != nil {
				return err
			}
		}
		var resolvers strings.Builder
		for list := acknowledgedLease.options[optionResolvers]; len(list) >= 4; list = list[4:] {
			fmt.Fprintf(&resolvers, "nameserver %s\n", net.IP(list[:4]))
		}
		if err := os.WriteFile("/etc/resolv.conf", []byte(resolvers.String()), 0o644); err != nil {
			return err
		}
		fmt.Printf("%s holds %s/%d from %s for %d seconds\n", device.Name, acknowledgedLease.address, prefix, acknowledgedLease.server, duration)
		// The next request names the held address and leaves the server option out, so any server on the
		// link may answer it.
		time.Sleep(time.Duration(duration/2) * time.Second)
		requested, server = acknowledgedLease.address, nil
	}
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: dhcp-client <interface|auto>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, "dhcp-client:", err)
		os.Exit(1)
	}
}
