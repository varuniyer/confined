package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"syscall"
	"unsafe"
)

// routeSocket returns a routing netlink socket, which takes the interface ioctls too.
func routeSocket() (int, error) {
	return syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
}

// netlinkRequest sends one routing netlink request and returns the error of the kernel's acknowledgment. The
// body starts with the message's fixed structure and holds its attributes after it.
func netlinkRequest(kind, flags uint16, body []byte) error {
	socket, err := routeSocket()
	if err != nil {
		return err
	}
	defer syscall.Close(socket)
	message := make([]byte, syscall.NLMSG_HDRLEN, syscall.NLMSG_HDRLEN+len(body))
	binary.NativeEndian.PutUint32(message, uint32(syscall.NLMSG_HDRLEN+len(body)))
	binary.NativeEndian.PutUint16(message[4:], kind)
	binary.NativeEndian.PutUint16(message[6:], flags|syscall.NLM_F_REQUEST|syscall.NLM_F_ACK)
	message = append(message, body...)
	if err := syscall.Sendto(socket, message, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return err
	}
	answer := make([]byte, 4096)
	length, _, err := syscall.Recvfrom(socket, answer, 0)
	if err != nil {
		return err
	}
	if length < syscall.NLMSG_HDRLEN+4 || binary.NativeEndian.Uint16(answer[4:]) != syscall.NLMSG_ERROR {
		return fmt.Errorf("the kernel answered with a message other than NLMSG_ERROR")
	}
	if number := int32(binary.NativeEndian.Uint32(answer[syscall.NLMSG_HDRLEN:])); number != 0 {
		return syscall.Errno(-number)
	}
	return nil
}

// attribute returns a routing attribute, padded to the next multiple of 4 bytes.
func attribute(kind uint16, value []byte) []byte {
	out := binary.NativeEndian.AppendUint16(nil, uint16(4+len(value)))
	out = binary.NativeEndian.AppendUint16(out, kind)
	out = append(out, value...)
	return append(out, make([]byte, -len(value)&3)...)
}

// interfaceUnionSize is the size of the union in struct ifreq.
const interfaceUnionSize = 24

// setInterface runs the interface ioctl with the value in the union that follows the name in struct ifreq.
func setInterface(name string, code uintptr, value *[interfaceUnionSize]byte) error {
	socket, err := routeSocket()
	if err != nil {
		return err
	}
	defer syscall.Close(socket)
	var request struct {
		name  [syscall.IFNAMSIZ]byte
		value [interfaceUnionSize]byte
	}
	copy(request.name[:syscall.IFNAMSIZ-1], name)
	request.value = *value
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(socket), code, uintptr(unsafe.Pointer(&request))); errno != 0 {
		return fmt.Errorf("%s: %w", name, errno)
	}
	*value = request.value
	return nil
}

func linkUp(name string) error {
	var value [interfaceUnionSize]byte
	if err := setInterface(name, syscall.SIOCGIFFLAGS, &value); err != nil {
		return err
	}
	binary.NativeEndian.PutUint16(value[:], binary.NativeEndian.Uint16(value[:])|syscall.IFF_UP)
	return setInterface(name, syscall.SIOCSIFFLAGS, &value)
}

func setMaximumTransmissionUnit(name string, unit uint16) error {
	var value [interfaceUnionSize]byte
	binary.NativeEndian.PutUint32(value[:], uint32(unit))
	return setInterface(name, syscall.SIOCSIFMTU, &value)
}

// replaceAddress assigns the interface the IPv4 address, or updates it, for the lease's duration in seconds.
func replaceAddress(index int, address net.IP, prefix int, duration uint32) error {
	// struct ifaddrmsg holds the family, the prefix length, the flags, the scope, and the interface's index.
	body := binary.NativeEndian.AppendUint32([]byte{syscall.AF_INET, byte(prefix), 0, 0}, uint32(index))
	body = append(body, attribute(syscall.IFA_LOCAL, address.To4())...)
	body = append(body, attribute(syscall.IFA_ADDRESS, address.To4())...)
	// struct ifa_cacheinfo holds the preferred and valid lifetimes and two timestamps, which the kernel sets.
	body = append(body, attribute(syscall.IFA_CACHEINFO, append(binary.NativeEndian.AppendUint32(binary.NativeEndian.AppendUint32(nil, duration), duration), make([]byte, 8)...))...)
	return netlinkRequest(syscall.RTM_NEWADDR, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, body)
}

// replaceDefaultRoute routes every other destination through the router on the interface.
func replaceDefaultRoute(index int, router net.IP) error {
	// struct rtmsg holds the family, the two prefix lengths, the type of service, the table, the protocol,
	// the scope, the type, and flags.
	body := []byte{syscall.AF_INET, 0, 0, 0, syscall.RT_TABLE_MAIN, syscall.RTPROT_BOOT, syscall.RT_SCOPE_UNIVERSE, syscall.RTN_UNICAST, 0, 0, 0, 0}
	body = append(body, attribute(syscall.RTA_GATEWAY, router.To4())...)
	body = append(body, attribute(syscall.RTA_OIF, binary.NativeEndian.AppendUint32(nil, uint32(index)))...)
	return netlinkRequest(syscall.RTM_NEWROUTE, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, body)
}
