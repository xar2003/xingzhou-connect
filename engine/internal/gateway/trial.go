package gateway

import (
	"context"
	"io"
	"net"
	"net/netip"
	"time"
)

// Reserved documentation address, handled only by authenticated short-lived
// trials in userspace. Never bind a TCP socket or dial this address on the host.
var trialTarget = netip.MustParseAddrPort("192.0.2.254:49793")

func WithTrialCheck(next Forward) Forward {
	return func(ctx context.Context, network string, dst netip.AddrPort, c net.Conn) {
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
