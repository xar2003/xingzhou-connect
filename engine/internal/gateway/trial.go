package gateway

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"time"
)

// Reserved documentation address, handled only by authenticated short-lived
// trials in userspace. Never bind a TCP socket or dial this address on the host.
var trialTarget = netip.MustParseAddrPort("192.0.2.254:49793")
var trialWeb = netip.MustParseAddrPort("192.0.2.253:8080")
var trialRequest = regexp.MustCompile("^GET /([0-9a-f]{32}) HTTP/1\\.1\\r\\nHost: (allow|deny|pick)\\.xz\\.test\\r\\nConnection: close\\r\\n\\r\\n$")

// Keep the HTTP fixture inside the authenticated trial stack. It accepts
// exactly three test hosts and a fresh nonce. There is no host HTTP server.
func trialHTTP(c net.Conn) {
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))
	r := bufio.NewReader(io.LimitReader(c, 192))
	var req string
	for i := 0; i < 4; i++ {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		req += line
	}
	m := trialRequest.FindStringSubmatch(req)
	if m == nil {
		return
	}
	_, _ = fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: 32\r\nConnection: close\r\n\r\n%s", m[1])
}

func WithTrialCheck(next Forward) Forward {
	return func(ctx context.Context, network string, dst netip.AddrPort, c net.Conn) {
		if dst == trialWeb {
			if network == "tcp4" {
				trialHTTP(c)
			}
			return
		}
		if dst != trialTarget {
			next(ctx, network, dst, c)
			return
		}
		// Fixed-size challenge replies only, bounded in time and count.
		_ = c.SetDeadline(time.Now().Add(24 * time.Second))
		stop := context.AfterFunc(ctx, func() { c.Close() })
		defer stop()
		var packet [33]byte
		for count := 0; count < 16; count++ {
			var n int
			var err error
			switch network {
			case "tcp4":
				n, err = io.ReadFull(c, packet[:32])
			case "udp4":
				n, err = c.Read(packet[:])
			default:
				return
			}
			if err != nil || n != 32 || string(packet[:4]) != "XZQ1" {
				return
			}
			packet[2] = 'R'
			if n, err = c.Write(packet[:32]); err != nil || n != 32 {
				return
			}
		}
	}
}
