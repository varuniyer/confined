// Package routenetlink sends requests to the kernel's routing netlink family.
package routenetlink

import (
	"encoding/binary"
	"fmt"
	"syscall"
)

// Socket returns a routing netlink socket, which takes the interface ioctls too.
func Socket() (int, error) {
	return syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
}

// Request sends one routing netlink request and returns the error of the kernel's acknowledgment. The
// body starts with the message's fixed structure and holds its attributes after it.
func Request(kind, flags uint16, body []byte) error {
	socket, err := Socket()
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

// Attribute returns a routing attribute, padded to the next multiple of 4 bytes.
func Attribute(kind uint16, value []byte) []byte {
	out := binary.NativeEndian.AppendUint16(nil, uint16(4+len(value)))
	out = binary.NativeEndian.AppendUint16(out, kind)
	out = append(out, value...)
	return append(out, make([]byte, -len(value)&3)...)
}
