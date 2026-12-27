package main

import (
	"encoding/binary"
	"os"
	"slices"
	"syscall"
	"unsafe"
)

// A seccomp program cannot see the socket of a listen (see refusesListen). The init therefore makes each listen of a process with a list of ports
// to bind itself, on a duplicate of the socket, and only where the socket holds a listed port.

func permitsTCPSocket(lists confinement) bool {
	return lists.AllowedSockets == nil || slices.Contains(*lists.AllowedSockets, "tcp4") || slices.Contains(*lists.AllowedSockets, "tcp6")
}

// notifiesListens reports whether the lists name ports to bind, without port 0, which admits any ephemeral one.
func notifiesListens(lists confinement) bool {
	return lists.BindTCPPorts != nil && len(*lists.BindTCPPorts) > 0 && !slices.Contains(*lists.BindTCPPorts, 0) && permitsTCPSocket(lists)
}

// receiveListenNotifications returns the files with one more, over which each launch image sends the listener of its
// filter, and answers the calls of each listener. It is a function, because its goroutine outlives the call.
func receiveListenNotifications(ports []int, files []*os.File) ([]*os.File, error) {
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_SEQPACKET|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return files, err
	}
	go func() {
		defer syscall.Close(pair[0])
		for {
			data, control := make([]byte, 1), make([]byte, syscall.CmsgSpace(4))
			count, controlCount, _, _, err := syscall.Recvmsg(pair[0], data, control, syscall.MSG_CMSG_CLOEXEC)
			if err == syscall.EINTR {
				continue
			}
			// The count is 0 once the init and every launch image closed the other end.
			if err != nil || count == 0 {
				return
			}
			messages, err := syscall.ParseSocketControlMessage(control[:controlCount])
			if err != nil {
				continue
			}
			for _, message := range messages {
				if listeners, err := syscall.ParseUnixRights(&message); err == nil {
					for _, listener := range listeners {
						go answerListens(listener, ports)
					}
				}
			}
		}
	}()
	return append(files, os.NewFile(uintptr(pair[1]), "listen notifications")), nil
}

// listenFilter hands each listen to the holder of the filter's listener and refuses io_uring_setup, whose
// rings listen without the call.
func listenFilter(callNumbers architectureNumbers) []syscall.SockFilter {
	return stackedFilter(callNumbers,
		syscall.SockFilter{Code: jumpEqual, Jf: 1, K: callNumbers.listen},
		syscall.SockFilter{Code: returnValue, K: 0x7fc00000}, // SECCOMP_RET_USER_NOTIF
		syscall.SockFilter{Code: jumpEqual, Jf: 1, K: 425},   // io_uring_setup, on every architecture
		refuse)
}

// installListenFilter installs the listen filter and sends its listener over the descriptor. It is the launch image's
// end of the socket whose other end receiveListenNotifications reads.
func installListenFilter(descriptor int, callNumbers architectureNumbers) error {
	filter := listenFilter(callNumbers)
	// The call is seccomp with SECCOMP_SET_MODE_FILTER. Its flags are NEW_LISTENER and WAIT_KILLABLE_RECV,
	// under which a non-fatal signal leaves a received call waiting for its answer.
	listener, _, errno := syscall.RawSyscall(callNumbers.seccomp, 1, 1<<3|1<<5, uintptr(unsafe.Pointer(&syscall.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]})))
	if errno != 0 {
		return errno
	}
	err := syscall.Sendmsg(descriptor, []byte{0}, syscall.UnixRights(int(listener)), nil, 0)
	syscall.Close(int(listener))
	syscall.Close(descriptor)
	return err
}

// answerListens answers the calls of the listener until every process under its filter has ended. It is a function,
// so its defer closes the listener when this listener ends.
func answerListens(listener int, ports []int) {
	defer syscall.Close(listener)
	for {
		// The event 1 is POLLIN.
		poll := struct {
			descriptor       int32
			events, returned int16
		}{int32(listener), 1, 0}
		if _, _, errno := syscall.Syscall6(syscall.SYS_PPOLL, uintptr(unsafe.Pointer(&poll)), 1, 0, 0, 0, 0); errno == syscall.EINTR {
			continue
		} else if errno != 0 || poll.returned&1 == 0 {
			return
		}
		// A seccomp_notif holds the ID, the thread, the flags, the call's number, the architecture, the
		// instruction pointer, and six arguments. SECCOMP_IOCTL_NOTIF_RECV takes a zeroed one.
		var notification [80]byte
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(listener), 0xc0502100, uintptr(unsafe.Pointer(&notification))); errno != 0 {
			continue
		}
		// A seccomp_notif_resp holds the ID, the value, the negated error, and the flags. listenFor leaves the
		// notification as it was, whose ID the response takes.
		var response [24]byte
		copy(response[:8], notification[:8])
		binary.NativeEndian.PutUint32(response[16:], uint32(-int32(listenFor(listener, notification, ports))))
		syscall.Syscall(syscall.SYS_IOCTL, uintptr(listener), 0xc0182101, uintptr(unsafe.Pointer(&response)))
	}
}

// listenFor listens on the socket of the notification's call where it holds a listed port or is a Unix socket.
// It is a function, so its defers close the descriptors of each call before the next one.
func listenFor(listener int, notification [80]byte, ports []int) syscall.Errno {
	// The calls are pidfd_open with PIDFD_THREAD, which the kernel defines as O_EXCL, and pidfd_getfd. Every
	// architecture shares their numbers.
	process, _, errno := syscall.Syscall(434, uintptr(binary.NativeEndian.Uint32(notification[8:])), syscall.O_EXCL, 0)
	if errno != 0 {
		return syscall.EPERM
	}
	defer syscall.Close(int(process))
	// SECCOMP_IOCTL_NOTIF_ID_VALID shows that the thread's number still names the caller.
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(listener), 0x40082102, uintptr(unsafe.Pointer(&notification))); errno != 0 {
		return syscall.EPERM
	}
	socket, _, errno := syscall.Syscall(438, process, uintptr(uint32(binary.NativeEndian.Uint64(notification[32:]))), 0)
	if errno != 0 {
		return errno
	}
	defer syscall.Close(int(socket))
	listenable := func() bool {
		address, err := syscall.Getsockname(int(socket))
		switch address := address.(type) {
		case *syscall.SockaddrInet4:
			return slices.Contains(ports, address.Port)
		case *syscall.SockaddrInet6:
			return slices.Contains(ports, address.Port)
		case *syscall.SockaddrUnix:
			return err == nil
		}
		return false
	}
	if !listenable() {
		return syscall.EPERM
	}
	if err := syscall.Listen(int(socket), int(int32(binary.NativeEndian.Uint64(notification[40:])))); err != nil {
		return err.(syscall.Errno)
	}
	// Another thread can release an ephemeral port that a connect took between the check and the listen.
	if !listenable() {
		syscall.Shutdown(int(socket), syscall.SHUT_RDWR)
		return syscall.EPERM
	}
	return 0
}
