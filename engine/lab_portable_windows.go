//go:build windows && xz_portable && !xz_isolated

package main

import (
	"context"
	"encoding/binary"
	"github.com/miekg/dns"
	"github.com/xar2003/xingzhou-connect/engine/internal/gateway"
	"github.com/xar2003/xingzhou-connect/engine/internal/udpbind"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"
)

const labName = "offline"
const labIf = "XingzhouConnect"
const labAddress = "172.31.254.1"

// This gateway never dials the network. Only a reserved DNS name and the
// trial challenge ports exist inside this authenticated, loopback-only peer.
func offlineDNS(ctx context.Context, network string, dst netip.AddrPort, c net.Conn) {
	if (network != "udp4" && network != "tcp4") || dst != netip.MustParseAddrPort("1.1.1.1:53") {
		return
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	var buf [4096]byte
	for i := 0; i < 256 && ctx.Err() == nil; i++ {
		_ = c.SetDeadline(time.Now().Add(30 * time.Second))
		var raw []byte
		if network == "tcp4" {
			var hdr [2]byte
			if _, err := io.ReadFull(c, hdr[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(hdr[:]))
			if n < 10 || n > len(buf) {
				return
			}
			if _, err := io.ReadFull(c, buf[:n]); err != nil {
				return
			}
			raw = buf[:n]
		} else {
			n, err := c.Read(buf[:])
			if err != nil {
				return
			}
			raw = buf[:n]
		}
		var q, r dns.Msg
		if q.Unpack(raw) != nil || q.Response || len(q.Question) != 1 {
			return
		}
		r.SetReply(&q)
		r.RecursionAvailable = true
		a := q.Question[0]
		if strings.EqualFold(a.Name, "probe.xz.test.") && a.Qtype == dns.TypeA && a.Qclass == dns.ClassINET {
			r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: a.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 0}, A: net.IPv4(192, 0, 2, 254)}}
		} else {
			r.Rcode = dns.RcodeServerFailure
		}
		data, err := r.Pack()
		if err != nil || len(data) > 65535 {
			return
		}
		if network == "tcp4" {
			frame := make([]byte, 2+len(data))
			binary.BigEndian.PutUint16(frame[:2], uint16(len(data)))
			copy(frame[2:], data)
			if _, err = c.Write(frame); err != nil {
				return
			}
		} else if _, err = c.Write(data); err != nil {
			return
		}
	}
}

func labSetup(p profile, real bool) (labPlan, error) {
	if p.Host != "192.0.2.245" || p.Port != 49793 || p.Address != "10.99.0.2" || p.DNS != "1.1.1.1" {
		return labPlan{}, invalid
	}
	for _, a := range p.Apps {
		if a.Via == "direct" {
			return labPlan{}, invalid
		}
	}
	for _, s := range p.Sites {
		if s.Via == "direct" {
			return labPlan{}, invalid
		}
	}
	all, err := net.Interfaces()
	if err != nil {
		return labPlan{}, err
	}
	for _, nic := range all {
		name := strings.ToLower(nic.Name)
		if real && nic.Flags&net.FlagUp != 0 && (name == "xingzhouconnect" || strings.Contains(name, "tokyodesk") || strings.Contains(name, "xz-lab") || strings.Contains(name, "wireguard") || strings.Contains(name, "tun0")) {
			return labPlan{}, invalid
		}
	}
	loop := netip.MustParseAddr("127.0.0.1")
	s, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		return labPlan{}, e
	}
	ap := s.LocalAddr().(*net.UDPAddr).AddrPort()
	s.Close()
	opt := gateway.Options{Mode: flavor, Host: netip.MustParseAddr(p.Host), Port: ap.Port(), Client: netip.MustParseAddr(p.Address), DNS: netip.MustParseAddr(p.DNS)}
	cfg, client, e := gateway.Generate(opt)
	if e != nil {
		return labPlan{}, e
	}
	defer clear(client)
	bind := &udpbind.Bind{Local: ap, Peer: netip.AddrPortFrom(loop, 0)}
	dev, err := cfg.Start(bind, gateway.WithTrialCheck(offlineDNS))
	if err != nil {
		return labPlan{}, err
	}
	// Per-run keys are created, paired and disposed in this process only.
	p.Host = "127.0.0.1"
	p.Port = int(ap.Port())
	p.Source = "127.0.0.1"
	p.Uplink = ""
	p.Index = 0
	p.Parameters = map[string]string{}
	for _, line := range strings.Split(string(client), "\n") {
		k, v, ok := strings.Cut(line, " = ")
		if !ok {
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
	config := p.config(real)
	// The TUN and its routes retain the desktop defaults. Outer sockets
	// must stay on loopback instead of the currently selected physical NIC.
	for _, out := range config["outbounds"].([]obj) {
		if out["type"] == "direct" {
			delete(out, "bind_interface")
			out["inet4_bind_address"] = "127.0.0.1"
		}
	}
	return labPlan{p: p, config: config, close: dev.Close, offlinePeer: true}, nil
}
