//go:build !xz_tcp && !xz_tls && (xz_test || xz_awg)

package main

import (
	"context"
	"encoding/binary"
	"github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/xar2003/xingzhou-connect/engine/internal/gateway"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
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
	var tcpDNSQueries atomic.Int32
	srv, e := cfg.Start(b, gateway.WithTrialCheck(func(ctx context.Context, n string, dst netip.AddrPort, c net.Conn) {
		if n == "tcp4" && dst == netip.MustParseAddrPort("1.1.1.1:53") {
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			var hdr [2]byte
			var buf [2048]byte
			for {
				if _, err := io.ReadFull(c, hdr[:]); err != nil {
					return
				}
				mlen := int(binary.BigEndian.Uint16(hdr[:]))
				if mlen < 10 || mlen > len(buf) {
					return
				}
				if _, err := io.ReadFull(c, buf[:mlen]); err != nil {
					return
				}
				var q, r dns.Msg
				if q.Unpack(buf[:mlen]) != nil || len(q.Question) != 1 {
					return
				}
				tcpDNSQueries.Add(1)
				r.SetReply(&q)
				r.RecursionAvailable = true
				q0 := q.Question[0]
				if strings.EqualFold(q0.Name, "echo.xz.test.") && q0.Qtype == dns.TypeA {
					r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q0.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 1}, A: net.IPv4(10, 99, 0, 1)}}
				} else {
					r.Rcode = dns.RcodeServerFailure
				}
				packed, err := r.Pack()
				if err != nil {
					return
				}
				frame := make([]byte, 2+len(packed))
				binary.BigEndian.PutUint16(frame[:2], uint16(len(packed)))
				copy(frame[2:], packed)
				if _, err := c.Write(frame); err != nil {
					return
				}
			}
		}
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

	// Verify multiplexed TCP private-dns resolution through tunnel.
	if core.dnsRouter == nil || core.privateDNS == nil {
		t.Fatal("missing injected DNSRouter or private-dns transport")
	}
	for i := 0; i < 2; i++ {
		dnsCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		ips, err := core.dnsRouter.Lookup(dnsCtx, "echo.xz.test", adapter.DNSQueryOptions{
			Transport:    core.privateDNS,
			Strategy:     C.DomainStrategyIPv4Only,
			DisableCache: true,
		})
		cancel()
		labOK(t, err)
		if len(ips) != 1 || ips[0].String() != "10.99.0.1" {
			t.Fatalf("unexpected TCP private-dns result: %#v", ips)
		}
	}
	if tcpDNSQueries.Load() < 2 {
		t.Fatalf("expected >=2 TCP DNS queries over tunnel, got %d", tcpDNSQueries.Load())
	}

	// Verify domain DialContext via DNSRouter and sleep/wake InterfaceUpdated(ctx).
	path, ok := core.Outbound().Outbound("proxy")
	if !ok {
		t.Fatal("missing proxy outbound")
	}
	if flavor == "awg" {
		listener, ok := path.(adapter.InterfaceUpdateListener)
		if !ok {
			t.Fatal("awg outbound does not implement adapter.InterfaceUpdateListener")
		}
		listener.InterfaceUpdated(context.Background())
		time.Sleep(150 * time.Millisecond)
		dialCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		conn, err := path.DialContext(dialCtx, "tcp", M.ParseSocksaddr("echo.xz.test:7443"))
		cancel()
		labOK(t, err)
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
		_, err = conn.Write([]byte("awg-domain-after-rebind"))
		labOK(t, err)
		got := make([]byte, len("awg-domain-after-rebind"))
		_, err = io.ReadFull(conn, got)
		conn.Close()
		labOK(t, err)
		if string(got) != "awg-domain-after-rebind" {
			t.Fatalf("unexpected echo after InterfaceUpdated: %q", string(got))
		}
	}

	if sessions.Load() < 2 {
		t.Fatal("no forwarded traffic")
	}
	t.Logf("%s service: %d flows, tcp-dns=%d, encrypted in=%d out=%d", flavor, sessions.Load(), tcpDNSQueries.Load(), b.Rx.Load(), b.Tx.Load())
}

type testWriter struct{ t *testing.T }

func (t testWriter) Write(b []byte) (int, error) {
	t.t.Log(strings.TrimSpace(string(b)))
	return len(b), nil
}
