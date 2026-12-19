// The connection-limiter command accepts TCP connections on file descriptor 3 and joins each allowed one
// to a service, at the path of its Unix socket or at its TCP address. It refuses a source outside the allowed prefixes, and it blocks a
// source that passes a limit, so every service behind it gets the same limits.
package main

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// A source's recent slice holds the start of each of its connections in the last minute.
type source struct {
	recent       []time.Time
	open         int
	blockedUntil *time.Time
}

func main() {
	if len(os.Args) < 7 {
		fmt.Fprintln(os.Stderr, "usage: connection-limiter <service socket or address> <connections per minute> <open connections> <block seconds> <proxy-protocol|plain> <allowed prefix>...")
		os.Exit(2)
	}
	perMinute, errPerMinute := strconv.Atoi(os.Args[2])
	openLimit, errOpen := strconv.Atoi(os.Args[3])
	blockSeconds, errBlock := strconv.Atoi(os.Args[4])
	var allowed []netip.Prefix
	var errPrefix error
	for _, argument := range os.Args[6:] {
		prefix, err := netip.ParsePrefix(argument)
		if err != nil {
			errPrefix = err
		}
		allowed = append(allowed, prefix)
	}
	listener, errListener := net.FileListener(os.NewFile(3, "listener"))
	for _, err := range []error{errPerMinute, errOpen, errBlock, errPrefix, errListener} {
		if err != nil {
			fmt.Fprintln(os.Stderr, "connection-limiter:", err)
			os.Exit(2)
		}
	}
	var lock sync.Mutex
	sources := map[netip.Addr]*source{}
	for {
		accepted, err := listener.Accept()
		if err != nil {
			fmt.Fprintln(os.Stderr, "connection-limiter:", err)
			os.Exit(1)
		}
		remote := accepted.RemoteAddr().(*net.TCPAddr).AddrPort()
		address := remote.Addr().Unmap()
		admitted := false
		for _, prefix := range allowed {
			admitted = admitted || prefix.Contains(address)
		}
		now := time.Now()
		lock.Lock()
		// A source that holds nothing leaves the map, so the map grows only with sources that are active.
		for other, state := range sources {
			if state.open == 0 && (state.blockedUntil == nil || now.After(*state.blockedUntil)) && (len(state.recent) == 0 || now.Sub(state.recent[len(state.recent)-1]) > time.Minute) {
				delete(sources, other)
			}
		}
		state, known := sources[address]
		if !known {
			state = &source{}
			sources[address] = state
		}
		for len(state.recent) > 0 && now.Sub(state.recent[0]) > time.Minute {
			state.recent = state.recent[1:]
		}
		blocked := state.blockedUntil != nil && now.Before(*state.blockedUntil)
		if admitted && !blocked && (len(state.recent) >= perMinute || state.open >= openLimit) {
			until := now.Add(time.Duration(blockSeconds) * time.Second)
			state.blockedUntil, blocked = &until, true
			fmt.Fprintf(os.Stderr, "blocked %s for %d seconds\n", address, blockSeconds)
		}
		admitted = admitted && !blocked
		if admitted {
			state.recent = append(state.recent, now)
			state.open++
		}
		lock.Unlock()
		if !admitted {
			accepted.Close()
			continue
		}
		go func() {
			defer func() {
				accepted.Close()
				lock.Lock()
				state.open--
				lock.Unlock()
			}()
			network := "tcp4"
			if strings.HasPrefix(os.Args[1], "/") {
				network = "unix"
			}
			service, err := net.Dial(network, os.Args[1])
			if err != nil {
				fmt.Fprintln(os.Stderr, "connection-limiter:", err)
				return
			}
			defer service.Close()
			if os.Args[5] == "proxy-protocol" {
				local := accepted.LocalAddr().(*net.TCPAddr).AddrPort()
				fmt.Fprintf(service, "PROXY TCP4 %s %s %d %d\r\n", address, local.Addr().Unmap(), remote.Port(), local.Port())
			}
			// Each direction ends with a half-close, so the other direction still delivers what is in flight.
			go func() {
				io.Copy(service, accepted)
				service.(interface{ CloseWrite() error }).CloseWrite()
			}()
			io.Copy(accepted, service)
			accepted.(*net.TCPConn).CloseWrite()
		}()
	}
}
