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

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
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
		if mode == "wg" {
			if len(c.Parameters) != 0 {
				t.Fatal("wg config should not carry AWG parameters")
			}
			badWG := c
			badWG.Parameters = map[string]string{"s1": "16"}
			if badWG.Check() == nil {
				t.Fatal("wg config accepted AWG parameters")
			}
		} else {
			if len(c.Parameters) != 11 || c.Check() != nil {
				t.Fatalf("unexpected awg params: %#v", c.Parameters)
			}
			for _, k := range []string{"jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4"} {
				if c.Parameters[k] == "" {
					t.Fatalf("missing randomized awg param %s", k)
				}
			}
			if c.Parameters["h1"] == "2101" && c.Parameters["h2"] == "2102" && c.Parameters["h3"] == "2103" && c.Parameters["h4"] == "2104" {
				t.Fatal("static AWG headers still used")
			}
			if c.Parameters["h1"] == c2.Parameters["h1"] && c.Parameters["h2"] == c2.Parameters["h2"] && c.Parameters["h3"] == c2.Parameters["h3"] && c.Parameters["h4"] == c2.Parameters["h4"] {
				t.Fatal("AWG headers were not randomized across deployments")
			}
			// JSON round-trip preserves randomized parameters.
			var decoded Config
			if err := json.Unmarshal(b, &decoded); err != nil || decoded.Check() != nil || decoded.Parameters["h1"] != c.Parameters["h1"] {
				t.Fatalf("AWG config JSON round-trip failed: %v", err)
			}
			// Legacy pre-0.2.0 AWG configs without Parameters remain valid for upgrades.
			legacy := c
			legacy.Parameters = nil
			if legacy.Check() != nil {
				t.Fatal("legacy AWG config without Parameters rejected")
			}
			// Invalid / overlapping AWG parameters rejected.
			for _, badParams := range []map[string]string{
				{"h1": "5000", "h2": "5000"},
				{"jmin": "300", "jmax": "100"},
				{"jc": "999"},
				{"s1": "10\nprivate_key=bad"},
				{"bad": "1"},
			} {
				badCfg := c
				badCfg.Parameters = badParams
				if badCfg.Check() == nil {
					t.Fatalf("invalid AWG params accepted: %#v", badParams)
				}
			}
		}
		o.Port = 22
		if o.Check() == nil {
			t.Fatal("accepted system port")
		}
	}
}

func TestStackOptionsAndCapacity(t *testing.T) {
	link, err := New(netip.MustParseAddr("10.99.0.2"), func(context.Context, string, netip.AddrPort, net.Conn) {})
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	if cap(link.slots) != 2048 {
		t.Fatalf("slots=%d want=2048", cap(link.slots))
	}
	var sack tcpip.TCPSACKEnabled
	if err := link.stack.TransportProtocolOption(tcp.ProtocolNumber, &sack); err != nil || !bool(sack) {
		t.Fatalf("TCPSACKEnabled not active: err=%v val=%v", err, sack)
	}
	var moderate tcpip.TCPModerateReceiveBufferOption
	if err := link.stack.TransportProtocolOption(tcp.ProtocolNumber, &moderate); err != nil || !bool(moderate) {
		t.Fatalf("TCPModerateReceiveBufferOption not active: err=%v val=%v", err, moderate)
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
		// Concurrent bidirectional writes exercise Relay under -race.
		errCh := make(chan error, 2)
		for _, ends := range [][2]net.Conn{{a, d}, {d, a}} {
			go func(src, dst net.Conn) {
				for i := 0; i < 32; i++ {
					payload := []byte("echo")
					if _, e := src.Write(payload); e != nil {
						errCh <- e
						return
					}
					buf := make([]byte, 4)
					if _, e := io.ReadFull(dst, buf); e != nil || string(buf) != "echo" {
						errCh <- io.ErrUnexpectedEOF
						return
					}
				}
				errCh <- nil
			}(ends[0], ends[1])
		}
		for i := 0; i < 2; i++ {
			if e := <-errCh; e != nil {
				t.Fatalf("relay mismatch (udp=%v): %v", udp, e)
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

func TestRelayIdleTimeoutAndOneWayActivity(t *testing.T) {
	// True idle connection closes after timeout.
	a, b := net.Pipe()
	c, d := net.Pipe()
	defer a.Close()
	defer d.Close()
	done := make(chan struct{})
	start := time.Now()
	go func() { RelayWithTimeout(context.Background(), b, c, true, 120*time.Millisecond); close(done) }()
	select {
	case <-done:
		if time.Since(start) < 80*time.Millisecond {
			t.Fatalf("idle relay closed too early: %v", time.Since(start))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("idle relay did not time out")
	}

	// One-way stream keeps connection alive past a single timeout window.
	a2, b2 := net.Pipe()
	c2, d2 := net.Pipe()
	defer a2.Close()
	defer d2.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done2 := make(chan struct{})
	go func() { RelayWithTimeout(ctx, b2, c2, false, 120*time.Millisecond); close(done2) }()
	for i := 0; i < 5; i++ {
		time.Sleep(45 * time.Millisecond)
		if _, err := a2.Write([]byte("ping")); err != nil {
			t.Fatalf("one-way stream dropped at step %d: %v", i, err)
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(d2, buf); err != nil || string(buf) != "ping" {
			t.Fatalf("one-way read failed at step %d: %v", i, err)
		}
	}
	cancel()
	<-done2
}

// Reproduces R13: both directions hand data into RelayWithTimeout while both
// receiving ends stay paused. Bounded write deadlines + coordinated stall
// timeout must release the relay cleanly without context cancellation or slot leaks.
func TestRelayBidirectionalWriteStallReleasesSlots(t *testing.T) {
	for _, datagram := range []bool{false, true} {
		link, err := New(netip.MustParseAddr("10.99.0.2"), func(context.Context, string, netip.AddrPort, net.Conn) {})
		if err != nil {
			t.Fatal(err)
		}
		defer link.Close()

		a, b := net.Pipe()
		c, d := net.Pipe()
		defer a.Close()
		defer b.Close()
		defer c.Close()
		defer d.Close()

		wait := 90 * time.Millisecond
		link.slots <- struct{}{}
		done := make(chan struct{})
		start := time.Now()
		go func() {
			defer func() {
				<-link.slots
				close(done)
			}()
			RelayWithTimeout(context.Background(), b, c, datagram, wait)
		}()

		for _, sink := range []net.Conn{a, d} {
			if err := sink.SetWriteDeadline(time.Now().Add(600 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			if n, err := sink.Write([]byte{42}); err != nil || n != 1 {
				t.Fatalf("datagram=%v write fixture n=%d err=%v", datagram, n, err)
			}
		}

		select {
		case <-done:
			if len(link.slots) != 0 {
				t.Fatalf("datagram=%v leaked relay slot: len=%d", datagram, len(link.slots))
			}
			t.Logf("datagram=%v bidirectional write stall released cleanly in %v", datagram, time.Since(start))
		case <-time.After(5 * wait):
			t.Fatalf("datagram=%v bidirectional write stall did not time out within %v", datagram, 5*wait)
		}
	}
}

func TestRelayPauseResumeAndHalfClose(t *testing.T) {
	// Brief pause (< timeout) followed by resumed traffic succeeds.
	a, b := net.Pipe()
	c, d := net.Pipe()
	defer a.Close()
	defer d.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { RelayWithTimeout(ctx, b, c, false, 180*time.Millisecond); close(done) }()

	time.Sleep(70 * time.Millisecond)
	errCh := make(chan error, 1)
	go func() {
		_, err := a.Write([]byte("resumed"))
		errCh <- err
	}()
	buf := make([]byte, 7)
	if _, err := io.ReadFull(d, buf); err != nil || string(buf) != "resumed" {
		t.Fatalf("pause/resume failed: %q err=%v", string(buf), err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("write failed: %v", err)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("cancel did not finish relay")
	}

	// Real TCP loopback half-close: client CloseWrite -> server finishes response cleanly.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		req, _ := io.ReadAll(conn)
		_, _ = conn.Write(append([]byte("ok:"), req...))
	}()

	cliConn, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cliConn.Close()
	inClient, inRelay := net.Pipe()
	defer inClient.Close()
	relayDone := make(chan struct{})
	go func() { RelayWithTimeout(context.Background(), inRelay, cliConn, false, 2*time.Second); close(relayDone) }()

	go func() {
		_, _ = inClient.Write([]byte("half"))
		_ = inClient.Close()
	}()
	<-srvDone
	select {
	case <-relayDone:
	case <-time.After(3 * time.Second):
		t.Fatal("half-close relay did not complete")
	}
}
