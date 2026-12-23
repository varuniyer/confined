// The outbound-proxy command is an HTTP CONNECT proxy on the listener of file descriptor 3. It connects
// to the destinations named in its arguments alone, as host:port, and only at a public address, whatever
// a destination's name resolves to.
package main

import (
	"bufio"
	"confined/init/connection-handling"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"time"
)

// The request, the name lookup, and the connect each get this long.
const stepTimeout = 10 * time.Second

// A request, its header included, has at most this many bytes.
const requestBytes = 4096

func main() {
	listener, err := net.FileListener(os.NewFile(3, "listener"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "outbound-proxy:", err)
		os.Exit(2)
	}
	for {
		accepted, ended := connectionhandling.Accept(listener, "outbound-proxy")
		go func() {
			defer ended()
			defer accepted.Close()
			accepted.SetReadDeadline(time.Now().Add(stepTimeout))
			buffered := bufio.NewReaderSize(io.LimitReader(accepted, requestBytes), requestBytes)
			request, err := http.ReadRequest(buffered)
			if err == nil && request.Method != http.MethodConnect {
				err = fmt.Errorf("%s is not CONNECT", request.Method)
			}
			var destination net.Conn
			var addresses []netip.Addr
			var port string
			if err == nil && !slices.Contains(os.Args[1:], request.Host) {
				err = fmt.Errorf("%s is not an allowed destination", request.Host)
			}
			if err == nil {
				var host string
				if host, port, err = net.SplitHostPort(request.Host); err == nil {
					lookup, cancel := context.WithTimeout(context.Background(), stepTimeout)
					addresses, err = net.DefaultResolver.LookupNetIP(lookup, "ip4", host)
					cancel()
				}
			}
			if err == nil {
				publicIndex := slices.IndexFunc(addresses, func(address netip.Addr) bool {
					// The resolver can return an IPv4 address in its IPv6 form, which no IPv4 block contains.
					address = address.Unmap()
					// These blocks are not globally reachable, apart from 192.0.0.9 and 192.0.0.10, per
					// https://www.iana.org/assignments/iana-ipv4-special-registry/. Multicast is outside it.
					return !address.IsMulticast() && (address.String() == "192.0.0.9" || address.String() == "192.0.0.10" ||
						!slices.ContainsFunc([]string{
							"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
							"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.2/32", "192.168.0.0/16",
							"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
						}, func(block string) bool { return netip.MustParsePrefix(block).Contains(address) }))
				})
				if publicIndex < 0 {
					err = fmt.Errorf("%s has no public address", request.Host)
				} else {
					destination, err = net.DialTimeout("tcp4", net.JoinHostPort(addresses[publicIndex].String(), port), stepTimeout)
				}
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, "refused:", err)
				io.WriteString(accepted, "HTTP/1.1 403 Forbidden\r\n\r\n")
				return
			}
			defer destination.Close()
			io.WriteString(accepted, "HTTP/1.1 200 Connection established\r\n\r\n")
			// The bytes that arrived after the request belong to the destination.
			bytesAfterRequest, _ := buffered.Peek(buffered.Buffered())
			destination.Write(bytesAfterRequest)
			connectionhandling.Join(accepted, destination)
		}()
	}
}
