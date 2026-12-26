//go:build !xz_tcp && !xz_tls && (xz_test || xz_awg)

package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"io"
	"net/netip"
	"testing"
)

func TestUDPProfile(t *testing.T) {
	client, e := ecdh.X25519().GenerateKey(rand.Reader)
	labOK(t, e)
	server, e := ecdh.X25519().GenerateKey(rand.Reader)
	labOK(t, e)
	shared := make([]byte, 32)
	_, e = rand.Read(shared)
	labOK(t, e)
	addr := netip.MustParseAddr("10.99.0.1")
	tun, n, e := netstack.CreateNetTUN([]netip.Addr{addr}, nil, 1380)
	labOK(t, e)
	<-tun.Events()
	local := netip.AddrPortFrom(localIP, 0)
	b := &fixedBind{Pin: pin, Local: local, Peer: local}
	srv := device.NewDevice(tun, b, device.NewLogger(device.LogLevelSilent, ""))
	defer srv.Close()
	settings := map[string]string{}
	if flavor == "awg" {
		settings = map[string]string{"h1": "301", "h2": "302", "h3": "303", "h4": "304", "s1": "8", "s2": "8"}
	}
	lines := ""
	for k, v := range settings {
		lines += k + "=" + v + "\n"
	}
	labOK(t, srv.IpcSet(fmt.Sprintf("private_key=%x\nlisten_port=0\n%sreplace_peers=true\npublic_key=%x\npreshared_key=%x\nallowed_ip=10.99.0.2/32\n", server.Bytes(), lines, client.PublicKey().Bytes(), shared)))
	labOK(t, srv.Up())
	tcp, e := n.ListenTCPAddrPort(netip.AddrPortFrom(addr, 7443))
	labOK(t, e)
	defer tcp.Close()
	go func() {
		c, e := tcp.Accept()
		if e != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()
	udp, e := n.ListenUDPAddrPort(netip.AddrPortFrom(addr, 7444))
	labOK(t, e)
	defer udp.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			size, src, e := udp.ReadFrom(buf)
			if e != nil {
				return
			}
			_, _ = udp.WriteTo(buf[:size], src)
		}
	}()
	enc := base64.StdEncoding.EncodeToString
	p := profile{Mode: flavor, Host: "127.0.0.1", Port: int(b.Address().Port()), Address: "10.99.0.2", DNS: "1.1.1.1",
		PrivateKey: enc(client.Bytes()), PublicKey: enc(server.PublicKey().Bytes()), PresharedKey: enc(shared), MTU: 1380, Keepalive: 25, Parameters: settings, Default: "proxy", Source: "127.0.0.1"}
	verifyOffline(t, p)
	bad := p
	bad.Host = "192.0.2.104"
	bad.Parameters = map[string]string{"s1": "5\nprivate_key=oops"}
	if bad.validate() == nil {
		t.Fatal("protocol injection accepted")
	}
	verifyEcho(t, p, true)
	if b.Rx.Load() == 0 || b.Tx.Load() == 0 {
		t.Fatal("no encrypted datagrams")
	}
	t.Logf("%s outer traffic rx=%d tx=%d", flavor, b.Rx.Load(), b.Tx.Load())
}
