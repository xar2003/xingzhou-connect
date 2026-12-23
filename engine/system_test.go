//go:build !xz_tcp && (xz_test || xz_awg)

package main

import (
	"context"
	"github.com/xar2003/xingzhou-connect/engine/internal/gateway"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
)

// Exercise the real gateway and client, substituting only the outer internet
// socket. The test never calls PublicForward, even on misconfiguration.
func TestDesktopAgainstServer(t *testing.T) {
	ln, e := net.ListenPacket("udp4", "127.0.0.1:0")
	labOK(t, e)
	port := uint16(ln.LocalAddr().(*net.UDPAddr).Port)
	ln.Close()
	o := gateway.Options{Mode: flavor, Host: netip.MustParseAddr("192.0.2.45"), Port: port,
		DNS: netip.MustParseAddr("1.1.1.1"), Client: netip.MustParseAddr("10.99.0.2")}
	cfg, client, e := gateway.Generate(o)
	labOK(t, e)
	b := &fixedBind{Pin: pin, Local: netip.AddrPortFrom(localIP, port), Peer: netip.AddrPortFrom(localIP, 0)}
	var sessions atomic.Int32
	srv, e := cfg.Start(b, gateway.WithTrialCheck(func(ctx context.Context, n string, dst netip.AddrPort, c net.Conn) {
		if dst.Addr().String() != "10.99.0.1" || n == "tcp4" && dst.Port() != 7443 || n == "udp4" && dst.Port() != 7444 {
			return
		}
		sessions.Add(1)
		left, right := net.Pipe()
		go func() {
			defer right.Close()
			buf := make([]byte, 8192)
			for {
				size, e := right.Read(buf)
				if e != nil {
					return
				}
				if _, e = right.Write(buf[:size]); e != nil {
					return
				}
			}
		}()
		defer left.Close()
		gateway.Relay(ctx, c, left, n == "udp4")
	}))
	labOK(t, e)
	defer srv.Close()
	p := profile{Mode: flavor, Address: o.Client.String(), DNS: o.DNS.String(), Host: "127.0.0.1", Port: int(port),
		MTU: 1380, Keepalive: 25, Source: "127.0.0.1", Parameters: map[string]string{}, Default: "proxy"}
	for _, s := range strings.Split(string(client), "\n") {
		k, v, found := strings.Cut(s, " = ")
		if !found {
			continue
		}
		switch k {
		case "PrivateKey":
			p.PrivateKey = v
		case "PublicKey":
			p.PublicKey = v
		case "PresharedKey":
			p.PresharedKey = v
		default:
			if paramName.MatchString(strings.ToLower(k)) {
				p.Parameters[strings.ToLower(k)] = v
			}
		}
	}
	verifyOffline(t, p)
	verifyEcho(t, p, true)
	core, e := create(context.Background(), p, false)
	labOK(t, e)
	defer core.Close()
	labOK(t, core.Start())
	labOK(t, trialExchange(context.Background(), core, testWriter{t}))
	if sessions.Load() < 2 {
		t.Fatal("no forwarded traffic")
	}
	t.Logf("%s service: %d flows, encrypted in=%d out=%d", flavor, sessions.Load(), b.Rx.Load(), b.Tx.Load())
}

type testWriter struct{ t *testing.T }

func (t testWriter) Write(b []byte) (int, error) {
	t.t.Log(strings.TrimSpace(string(b)))
	return len(b), nil
}
