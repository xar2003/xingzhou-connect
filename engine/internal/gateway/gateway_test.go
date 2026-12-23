package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestWebTrial(t *testing.T) {
	const nonce = "ab23ab23ab23ab23ab23ab23ab23ab23"
	for _, tc := range []struct {
		host, token string
		ok          bool
	}{
		{"allow.xz.test", nonce, true},
		{"deny.xz.test", nonce, true}, // client must block this before the gateway
		{"pick.xz.test", nonce, true},
		{"external.example.com", nonce, false},
		{"allow.xz.test", "untrusted", false},
	} {
		reader, writer := net.Pipe()
		_ = reader.SetDeadline(time.Now().Add(2 * time.Second))
		fwd := WithTrialCheck(func(context.Context, string, netip.AddrPort, net.Conn) { t.Error("trial target escaped") })
		go func() { defer writer.Close(); fwd(context.Background(), "tcp4", trialWeb, writer) }()
		_, err := io.WriteString(reader, "GET /"+tc.token+" HTTP/1.1\r\nHost: "+tc.host+"\r\nConnection: close\r\n\r\n")
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(reader)
		reader.Close()
		if err != nil || tc.ok != strings.HasSuffix(string(b), nonce) || !tc.ok && len(b) > 0 {
			t.Fatalf("bad trial response for %s", tc.host)
		}
	}
}

func TestAddresses(t *testing.T) {
	for _, s := range []string{"0.0.0.0", "127.0.0.1", "::1", "100.64.1.2", "10.1.0.4", "172.16.0.1", "192.168.0.1", "169.254.169.254", "168.63.129.16", "198.18.1.1", "224.0.0.251", "255.255.255.255", "192.0.2.1", "::ffff:10.0.0.1"} {
		if Public(netip.MustParseAddr(s)) {
			t.Error("special range accepted", s)
		}
	}
	if !Public(netip.MustParseAddr("1.1.1.1")) {
		t.Fatal("public rejected")
	}
}
func TestTrialChallenge(t *testing.T) {
	for _, network := range []string{"tcp4", "udp4"} {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		answer := WithTrialCheck(func(context.Context, string, netip.AddrPort, net.Conn) { t.Error("dialed trial IP") })
		go answer(context.Background(), network, trialTarget, b)
		a.SetDeadline(time.Now().Add(2 * time.Second))
		request := append([]byte("XZQ1"), make([]byte, 28)...)
		if _, e := a.Write(request); e != nil {
			t.Fatal(e)
		}
		if _, e := io.ReadFull(a, request); e != nil || string(request[:4]) != "XZR1" {
			t.Fatal("missing reply")
		}
	}
}
func TestNodeProfiles(t *testing.T) {
	for _, mode := range []string{"wg", "awg"} {
		o := Options{mode, netip.MustParseAddr("192.0.2.4"), 40001, netip.MustParseAddr("10.99.0.2"), netip.MustParseAddr("1.1.1.1")}
		c, client, e := Generate(o)
		if e != nil {
			t.Fatal(e)
		}
		b, _ := json.Marshal(c)
		priv := strings.Split(strings.Split(string(client), "PrivateKey = ")[1], "\n")[0]
		if bytes.Contains(b, []byte(priv)) || bytes.Contains(client, []byte(c.ServerSecret)) || strings.Contains(string(client), "H1 =") != (mode == "awg") {
			t.Fatal("identity or protocol mismatch")
		}
		c2, client2, e := Generate(o)
		if e != nil || c.Shared == c2.Shared || c.ServerSecret == c2.ServerSecret || bytes.Equal(client, client2) {
			t.Fatal("identities reused")
		}
		o.Port = 22
		if o.Check() == nil {
			t.Fatal("accepted system port")
		}
	}
}
func TestRelay(t *testing.T) {
	for _, udp := range []bool{false, true} {
		a, b := net.Pipe()
		c, d := net.Pipe()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { Relay(ctx, b, c, udp); close(done) }()
		_ = a.SetDeadline(time.Now().Add(time.Second * 2))
		_ = d.SetDeadline(time.Now().Add(time.Second * 2))
		for _, ends := range [][2]net.Conn{{a, d}, {d, a}} {
			go func(src net.Conn) { _, _ = src.Write([]byte("echo")) }(ends[0])
			buf := make([]byte, 4)
			if _, e := io.ReadFull(ends[1], buf); e != nil || string(buf) != "echo" {
				t.Fatal("relay mismatch")
			}
		}
		cancel()
		a.Close()
		d.Close()
		select {
		case <-done:
		case <-time.After(time.Second * 3):
			t.Fatal("relay remained alive")
		}
	}
}
