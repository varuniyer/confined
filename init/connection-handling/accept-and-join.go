// Package connectionhandling holds what the connection limiter and the outbound proxy share: how each accepts
// a connection, how many connections each holds open, and how each joins two connections.
package connectionhandling

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"time"
)

// MaximumOpenConnections is the number of connections that one helper holds open at a time.
const MaximumOpenConnections = 1024

// IdleTimeout is how long a joined pair of connections stays open without a byte in either direction.
var IdleTimeout = 30 * time.Minute

var open, lastLogged atomic.Int64

// Accept returns the listener's next connection and the function that its handler calls at its end.
// It waits a second after an error that passes, such as a process at its limit of descriptors, and it
// closes a connection that arrives while MaximumOpenConnections are open.
func Accept(listener net.Listener, helper string) (net.Conn, func()) {
	for {
		accepted, err := listener.Accept()
		var passing interface{ Temporary() bool }
		if errors.As(err, &passing) && passing.Temporary() {
			fmt.Fprintf(os.Stderr, "%s: %v\n", helper, err)
			time.Sleep(time.Second)
			continue
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", helper, err)
			os.Exit(1)
		}
		if open.Add(1) <= MaximumOpenConnections {
			return accepted, func() { open.Add(-1) }
		}
		open.Add(-1)
		accepted.Close()
		// One line a minute reports the closed connections, whatever their number.
		if now, logged := time.Now().Unix(), lastLogged.Load(); now-logged >= 60 && lastLogged.CompareAndSwap(logged, now) {
			fmt.Fprintf(os.Stderr, "%s: closed a connection, because %d are open\n", helper, MaximumOpenConnections)
		}
	}
}

type halfClosing interface {
	net.Conn
	CloseWrite() error
}

// Join copies each direction between the two connections until the second one's data ends. Each
// direction ends with a half-close, so the other direction still delivers what is in flight.
func Join(first, second net.Conn) {
	var lastByte atomic.Int64
	copyDirection := func(to, from halfClosing) {
		buffer := make([]byte, 16<<10)
		// A read deadline that passed while the other direction carried data starts over from that data.
		for idleAt := time.Now().Add(IdleTimeout); time.Now().Before(idleAt); idleAt = time.Unix(0, lastByte.Load()).Add(IdleTimeout) {
			from.SetReadDeadline(idleAt)
			count, err := from.Read(buffer)
			if count > 0 {
				lastByte.Store(time.Now().UnixNano())
				to.SetWriteDeadline(time.Now().Add(IdleTimeout))
				if _, errWrite := to.Write(buffer[:count]); errWrite != nil {
					break
				}
			}
			if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
				break
			}
		}
		to.CloseWrite()
	}
	go copyDirection(second.(halfClosing), first.(halfClosing))
	copyDirection(first.(halfClosing), second.(halfClosing))
}
