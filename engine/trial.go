package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

// A LAN-only lab operation, always without a TUN inbound. It tests an explicit
// peer using the same outbound implementation as run, independent of DNS.
func (p profile) lanOnly() bool {
	a, _ := netip.ParseAddr(p.Source)
	b, _ := netip.ParseAddr(p.Host)
	return p.Mode != "tcp" && p.Mode != "tls" && a.IsPrivate() && b.IsPrivate() && a != b
}
func trialExchange(ctx context.Context, core interface{ Outbound() adapter.OutboundManager }, log io.Writer) error {
	path, ok := core.Outbound().Outbound("proxy")
	if !ok {
		return invalid
	}
	ctx, cancel := context.WithTimeout(ctx, 13*time.Second)
	defer cancel()
	for _, transport := range []string{"tcp", "udp"} {
		started := time.Now()
		s, e := path.DialContext(ctx, transport, M.ParseSocksaddr("192.0.2.254:49793"))
		if e != nil {
			return e
		}
		defer s.Close()
		deadline, _ := ctx.Deadline()
		if err := s.SetDeadline(deadline); err != nil {
			return err
		}
		for i := 0; i < 4; i++ {
			var msg, reply [32]byte
			copy(msg[:4], "XZQ1")
			if _, e = rand.Read(msg[4:]); e != nil {
				return e
			}
			if n, e := s.Write(msg[:]); e != nil || n != len(msg) {
				return errors.New("write failed")
			}
			msg[2] = 'R'
			if _, e = io.ReadFull(s, reply[:]); e != nil || !bytes.Equal(reply[:], msg[:]) {
				return errors.New("mismatched reply")
			}
		}
		fmt.Fprintf(log, "TRIAL %s %s 4/4 %.2f ms\n", flavor, transport, time.Since(started).Seconds()*1000)
	}
	return nil
}
