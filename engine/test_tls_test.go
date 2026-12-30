//go:build windows && xz_tls && !xz_awg && !xz_tcp

package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/xar2003/xingzhou-connect/engine/internal/tdtls"
	"golang.org/x/sys/windows"
)

func startLoopbackTDTLS(t *testing.T) (port int, sni, certSHA256, pskHex string, srv *tdtls.Server) {
	t.Helper()
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	pskPath := filepath.Join(dir, "psk.hex")
	sni = "node-01.xingzhou.internal"

	res, err := tdtls.GenerateConfig(tdtls.GenConfigParams{
		OutCert: certPath,
		OutKey:  keyPath,
		OutPSK:  pskPath,
		SNI:     sni,
		Server:  "127.0.0.1",
		Port:    443,
	})
	labOK(t, err)
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	labOK(t, err)
	psk, err := hex.DecodeString(res.PSKHex)
	labOK(t, err)

	srv, err = tdtls.NewServer(tdtls.ServerConfig{
		Cert:         cert,
		PSK:          psk,
		MaxSessions:  64,
		IdleTimeout:  30 * time.Second,
		AllowPrivate: true,
	})
	labOK(t, err)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	labOK(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
		<-done
	})
	return ln.Addr().(*net.TCPAddr).Port, sni, res.CertSHA256, res.PSKHex, srv
}

func startLocalTCPEcho(t *testing.T) *net.TCPAddr {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	labOK(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr)
}

func startLocalUDPEcho(t *testing.T) *net.UDPAddr {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	labOK(t, err)
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteToUDP(buf[:n], from)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr)
}

func TestAnyTLSProfileAndEndToEndWithTelemetryPipe(t *testing.T) {
	srvPort, sni, certSHA256, pskHex, srv := startLoopbackTDTLS(t)
	tcpEcho := startLocalTCPEcho(t)
	udpEcho := startLocalUDPEcho(t)

	p := profile{
		Mode:              "tls",
		Host:              "127.0.0.1",
		Port:              srvPort,
		TlsSni:            sni,
		TlsCertSha256:     certSHA256,
		TlsPskHex:         pskHex,
		TlsMinIdle:        2,
		TlsMaxIdle:        8,
		TlsIdleTimeoutSec: 90,
		TlsPaddingMin:     16,
		TlsPaddingMax:     256,
		Default:           "proxy",
	}

	// 1. Offline validation + TLS-specific negative checks.
	verifyOffline(t, p)
	validRemote := p
	validRemote.Host = "198.51.100.20"
	for _, mutate := range []func(*profile){
		func(q *profile) { q.TlsSni = "" },
		func(q *profile) { q.TlsSni = "bad host" },
		func(q *profile) { q.TlsCertSha256 = strings.ToLower(q.TlsCertSha256) },
		func(q *profile) { q.TlsCertSha256 = "ABC" },
		func(q *profile) { q.TlsPskHex = strings.Repeat("00", 32) },
		func(q *profile) { q.TlsPskHex = "not-hex" },
		func(q *profile) { q.TlsMinIdle = -1 },
		func(q *profile) { q.TlsMinIdle = 17 },
		func(q *profile) { q.TlsMaxIdle = 0 },
		func(q *profile) { q.TlsMaxIdle = 33 },
		func(q *profile) { q.TlsMinIdle = 6; q.TlsMaxIdle = 4 },
		func(q *profile) { q.TlsIdleTimeoutSec = 14 },
		func(q *profile) { q.TlsIdleTimeoutSec = 601 },
		func(q *profile) { q.TlsPaddingMin = -1 },
		func(q *profile) { q.TlsPaddingMax = 1025 },
		func(q *profile) { q.TlsPaddingMin = 200; q.TlsPaddingMax = 100 },
		func(q *profile) { q.Address = "10.99.0.2" },
		func(q *profile) { q.PrivateKey = "x" },
		func(q *profile) { q.PublicKey = "x" },
		func(q *profile) { q.PresharedKey = "x" },
		func(q *profile) { q.Parameters = map[string]string{"s1": "8"} },
		func(q *profile) { q.User = "alice" },
		func(q *profile) { q.HostKey = "ssh-ed25519 AAAA" },
		func(q *profile) { q.SSHKey = "key" },
	} {
		q := validRemote
		mutate(&q)
		if q.validate() == nil {
			t.Fatalf("invalid TLS profile accepted: %+v", q)
		}
	}

	// 2. Real sing-box create + Start with xz-tls outbound <-> real tdtls.Server.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	core, err := create(ctx, p, false)
	labOK(t, err)
	defer core.Close()
	labOK(t, core.Start())

	out, ok := core.Outbound().Outbound("proxy")
	if !ok {
		t.Fatal("xz-tls proxy outbound not registered")
	}
	tlsOut, ok := out.(*tlsOutbound)
	if !ok {
		t.Fatalf("expected *tlsOutbound, got %T", out)
	}

	// Wait for warmer to pre-populate idle pool.
	warmUntil := time.Now().Add(4 * time.Second)
	for time.Now().Before(warmUntil) && tlsOut.client.IdleCount() < 2 {
		time.Sleep(25 * time.Millisecond)
	}
	if tlsOut.client.IdleCount() < 1 {
		t.Fatalf("warmer did not open idle sessions: idle=%d", tlsOut.client.IdleCount())
	}

	// TCP echo over pooled session.
	tcpDst := M.ParseSocksaddr(tcpEcho.String())
	for i := 0; i < 3; i++ {
		c, err := out.DialContext(ctx, "tcp", tcpDst)
		labOK(t, err)
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		msg := []byte("xingzhou-anytls-e2e-tcp-" + strconv.Itoa(i))
		_, err = c.Write(msg)
		labOK(t, err)
		got := make([]byte, len(msg))
		_, err = io.ReadFull(c, got)
		labOK(t, err)
		if string(got) != string(msg) {
			t.Fatalf("tcp echo mismatch: got %q want %q", got, msg)
		}
		_ = c.Close()
	}

	// UDP echo over xz-tls ListenPacket.
	udpDst := M.ParseSocksaddr(udpEcho.String())
	pc, err := out.ListenPacket(ctx, udpDst)
	labOK(t, err)
	_ = pc.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = pc.WriteTo([]byte("xingzhou-anytls-e2e-udp"), udpEcho)
	labOK(t, err)
	ubuf := make([]byte, 128)
	n, _, err := pc.ReadFrom(ubuf)
	labOK(t, err)
	if string(ubuf[:n]) != "xingzhou-anytls-e2e-udp" {
		t.Fatalf("udp echo mismatch: %q", string(ubuf[:n]))
	}
	_ = pc.Close()

	// Ensure server telemetry has populated.
	_, err = tlsOut.client.RefreshTelemetry(ctx)
	labOK(t, err)

	// 3. Real Windows Named Pipe XINGZHOU_TELEM_PIPE telemetry snapshot E2E.
	pipeName := "XingzhouConnect-Telem-e2e" + strconv.Itoa(os.Getpid()) + "ab"
	fullPath, err := windows.UTF16PtrFromString(`\\.\pipe\` + pipeName)
	labOK(t, err)
	h, err := windows.CreateNamedPipe(
		fullPath,
		windows.PIPE_ACCESS_DUPLEX,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT,
		1, 65536, 65536, 0, nil,
	)
	labOK(t, err)
	pipeFile := os.NewFile(uintptr(h), pipeName)
	defer pipeFile.Close()

	connected := make(chan error, 1)
	go func() {
		e := windows.ConnectNamedPipe(h, nil)
		if e != nil && e != windows.ERROR_PIPE_CONNECTED {
			connected <- e
			return
		}
		connected <- nil
	}()

	t.Setenv(telemetryEnvVar, pipeName)
	startTelemetryIPC(ctx, newTelemetryProvider(time.Now().Add(-5*time.Second), core.tracker, tlsOut))

	select {
	case err := <-connected:
		labOK(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("telemetry IPC did not connect to XINGZHOU_TELEM_PIPE")
	}

	_, err = pipeFile.Write([]byte("SNAPSHOT\n"))
	labOK(t, err)
	rd := bufio.NewReaderSize(pipeFile, 65536)
	line, err := rd.ReadBytes('\n')
	labOK(t, err)
	if len(line) > telemetryMaxPayloadBytes {
		t.Fatalf("telemetry line exceeded 60 KiB: %d", len(line))
	}
	var snap TelemetrySnapshot
	labOK(t, json.Unmarshal(line, &snap))
	if snap.Schema != telemetrySchema || snap.Mode != "tls" {
		t.Fatalf("unexpected header: %+v", snap)
	}
	if !snap.TLS.Configured || !snap.TLS.Ready || !snap.TLS.ServerTelemOK || snap.TLS.ServerRev != "1.8.0" || snap.TLS.Port != srvPort || snap.TLS.PoolHits < 3 {
		t.Fatalf("unexpected TLS telemetry snapshot: %+v", snap.TLS)
	}
	if srv.TotalStreams() < 4 {
		t.Fatalf("expected >= 4 server streams, got %d", srv.TotalStreams())
	}

	// 4. Wrong cert_sha256 pin MUST be rejected by xz-tls.
	bad := p
	bad.TlsMinIdle = 0
	if strings.HasPrefix(bad.TlsCertSha256, "00") {
		bad.TlsCertSha256 = "FF" + bad.TlsCertSha256[2:]
	} else {
		bad.TlsCertSha256 = "00" + bad.TlsCertSha256[2:]
	}
	badCore, err := create(ctx, bad, false)
	labOK(t, err)
	defer badCore.Close()
	labOK(t, badCore.Start())
	badOut, _ := badCore.Outbound().Outbound("proxy")
	dctx, dcancel := context.WithTimeout(ctx, 3*time.Second)
	defer dcancel()
	if c, err := badOut.DialContext(dctx, "tcp", tcpDst); err == nil {
		_ = c.Close()
		t.Fatal("wrong cert_sha256 pin was accepted by xz-tls")
	}
}

func TestDualExitProfileValidationAndDNSPrecedence(t *testing.T) {
	base := makeFlavorTestProfile(t)
	base.DirectDNS = "192.0.2.53"
	base.Uplink = "Ethernet"
	base.Source = "192.0.2.10"
	base.Secondary = &secondaryTLSProfile{
		Host:              "198.51.100.88",
		Port:              443,
		TlsSni:            "node-02.xingzhou.internal",
		TlsCertSha256:     strings.Repeat("CD", 32),
		TlsPskHex:         strings.Repeat("ef", 32),
		TlsMinIdle:        1,
		TlsMaxIdle:        4,
		TlsIdleTimeoutSec: 90,
		TlsPaddingMin:     16,
		TlsPaddingMax:     64,
	}
	base.Apps = []routeRule{
		{"claude.exe", "secondary", false},
		{"browser.exe", "web", false},
	}
	base.Sites = []routeRule{
		{"claude.ai", "secondary", true},
		{"sec.example.org", "secondary", true},
		{"api.sec.example.org", "proxy", false},
		{"bilibili.com", "direct", true},
	}

	// 1. Valid dual-exit profile passes readProfile + manage("check").
	raw, err := json.Marshal(base)
	labOK(t, err)
	decoded, err := readProfile(raw)
	labOK(t, err)
	if decoded.Secondary == nil || decoded.Secondary.Host != "198.51.100.88" {
		t.Fatalf("secondary profile not decoded: %+v", decoded.Secondary)
	}
	checkProf := base
	checkProf.Uplink, checkProf.Source, checkProf.Index = "", "", 0
	rawCheck, err := json.Marshal(checkProf)
	labOK(t, err)
	var checkOut strings.Builder
	labOK(t, manage("check", strings.NewReader(string(rawCheck)+"\n"), &checkOut))
	if checkOut.String() != "CHECKED tls\n" {
		t.Fatalf("unexpected dual-exit check output: %q", checkOut.String())
	}

	// 2. Same host + different port is allowed; exact identical endpoint+creds is rejected.
	sameHostDiffPort := base
	secCopy := *base.Secondary
	secCopy.Host = base.Host
	secCopy.Port = 8443
	secCopy.TlsSni = base.TlsSni
	secCopy.TlsCertSha256 = base.TlsCertSha256
	secCopy.TlsPskHex = base.TlsPskHex
	sameHostDiffPort.Secondary = &secCopy
	labOK(t, sameHostDiffPort.validate())

	dupSec := *base.Secondary
	dupSec.Host = base.Host
	dupSec.Port = base.Port
	dupSec.TlsSni = strings.ToUpper(base.TlsSni)
	dupSec.TlsCertSha256 = base.TlsCertSha256
	dupSec.TlsPskHex = strings.ToUpper(base.TlsPskHex)
	dupProf := base
	dupProf.Secondary = &dupSec
	if dupProf.validate() == nil {
		t.Fatal("identical primary and secondary TLS endpoints accepted")
	}

	// 3. Negative checks on Secondary fields.
	for _, mutate := range []func(*secondaryTLSProfile){
		func(s *secondaryTLSProfile) { s.Host = "127.0.0.1" },
		func(s *secondaryTLSProfile) { s.Port = 0 },
		func(s *secondaryTLSProfile) { s.TlsSni = "" },
		func(s *secondaryTLSProfile) { s.TlsCertSha256 = strings.ToLower(s.TlsCertSha256) },
		func(s *secondaryTLSProfile) { s.TlsPskHex = strings.Repeat("00", 32) },
		func(s *secondaryTLSProfile) { s.TlsMinIdle = 5; s.TlsMaxIdle = 2 },
		func(s *secondaryTLSProfile) { s.TlsIdleTimeoutSec = 10 },
		func(s *secondaryTLSProfile) { s.TlsPaddingMin = 100; s.TlsPaddingMax = 50 },
	} {
		q := base
		sc := *base.Secondary
		mutate(&sc)
		q.Secondary = &sc
		if q.validate() == nil {
			t.Fatalf("invalid secondary TLS profile accepted: %+v", sc)
		}
	}

	// 4. Config verifies both proxy & secondary outbounds bind uplink+source and secondary-dns has connect_timeout=4s.
	cfg := base.config(false)
	var foundProxy, foundSec bool
	for _, o := range cfg["outbounds"].([]obj) {
		if o["tag"] == "proxy" {
			foundProxy = true
			if o["bind_interface"] != base.Uplink || o["inet4_bind_address"] != base.Source {
				t.Fatalf("proxy outbound lost bind/source: %#v", o)
			}
		}
		if o["tag"] == "secondary" {
			foundSec = true
			if o["bind_interface"] != base.Uplink || o["inet4_bind_address"] != base.Source || o["server"] != "198.51.100.88" {
				t.Fatalf("secondary outbound wrong config: %#v", o)
			}
		}
	}
	if !foundProxy || !foundSec {
		t.Fatalf("missing outbounds: proxy=%v secondary=%v", foundProxy, foundSec)
	}
	dnsCfg := cfg["dns"].(obj)
	var foundSecDNS bool
	for _, s := range dnsCfg["servers"].([]obj) {
		if s["tag"] == "secondary-dns" {
			foundSecDNS = true
			if s["type"] != "tls" || s["detour"] != "secondary" || s["connect_timeout"] != "4s" || s["server"] != "1.1.1.1" || s["server_port"] != 853 {
				t.Fatalf("unexpected secondary-dns config: %#v", s)
			}
		}
	}
	if !foundSecDNS {
		t.Fatal("missing secondary-dns server")
	}

	// 5. DNS precedence WITH DirectDNS: explicit secondary beats protectedProxySuffixes & geosite-cn.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	core, err := create(ctx, base, false)
	labOK(t, err)
	defer core.Close()
	if core.secondaryDNS == nil || core.secondaryHost.String() != "198.51.100.88" {
		t.Fatalf("engineBox secondary DNS/host missing: dns=%v host=%v", core.secondaryDNS, core.secondaryHost)
	}
	rs, ok := core.Router().RuleSet(geositeCNTag)
	if !ok || rs == nil {
		t.Fatal("missing geosite-cn ruleset")
	}
	for _, tc := range []struct {
		domain, want string
	}{
		{"claude.ai", "secondary-dns"},
		{"api.claude.ai", "secondary-dns"},
		{"other.sec.example.org", "secondary-dns"},
		{"api.sec.example.org", "private-dns"},
		{"openai.com", "private-dns"},
		{"bilibili.com", "direct-dns"},
		{"router.local", "lan-dns"},
		{"unknown-foreign.example.com", "private-dns"},
	} {
		if got := resolveDNSRule(t, dnsCfg, tc.domain, rs); got != tc.want {
			t.Errorf("dual-exit with directDNS %s -> %s want %s", tc.domain, got, tc.want)
		}
	}

	// 6. DNS precedence WITHOUT DirectDNS: secondary sites STILL resolve via secondary-dns!
	noDirect := base
	noDirect.DirectDNS = ""
	noDirectCfg := noDirect.config(false)
	noDirectDNS := noDirectCfg["dns"].(obj)
	for _, tc := range []struct {
		domain, want string
	}{
		{"claude.ai", "secondary-dns"},
		{"api.sec.example.org", "private-dns"},
		{"other.sec.example.org", "secondary-dns"},
		{"bilibili.com", "private-dns"},
		{"router.local", "lan-dns"},
	} {
		if got := resolveDNSRule(t, noDirectDNS, tc.domain); got != tc.want {
			t.Errorf("dual-exit without directDNS %s -> %s want %s", tc.domain, got, tc.want)
		}
	}
	coreNoDirect, err := create(ctx, noDirect, false)
	labOK(t, err)
	defer coreNoDirect.Close()
}

func TestDualExitEndToEndTrafficChoicesStallResetAndTelemetry(t *testing.T) {
	portA, sniA, certA, pskA, srvA := startLoopbackTDTLS(t)
	portB, sniB, certB, pskB, srvB := startLoopbackTDTLS(t)
	tcpEcho := startLocalTCPEcho(t)

	p := profile{
		Mode:              "tls",
		Host:              "127.0.0.1",
		Port:              portA,
		TlsSni:            sniA,
		TlsCertSha256:     certA,
		TlsPskHex:         pskA,
		TlsMinIdle:        1,
		TlsMaxIdle:        4,
		TlsIdleTimeoutSec: 90,
		TlsPaddingMin:     16,
		TlsPaddingMax:     64,
		Secondary: &secondaryTLSProfile{
			Host:              "127.0.0.1",
			Port:              portB,
			TlsSni:            sniB,
			TlsCertSha256:     certB,
			TlsPskHex:         pskB,
			TlsMinIdle:        1,
			TlsMaxIdle:        4,
			TlsIdleTimeoutSec: 90,
			TlsPaddingMin:     16,
			TlsPaddingMax:     64,
		},
		Apps:    []routeRule{{"browser.exe", "web", false}},
		Sites:   []routeRule{{"sec.example.org", "secondary", true}},
		Default: "proxy",
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	core, err := create(ctx, p, false)
	labOK(t, err)
	defer core.Close()
	labOK(t, core.Start())

	outA, ok := core.Outbound().Outbound("proxy")
	if !ok {
		t.Fatal("missing primary proxy outbound")
	}
	outB, ok := core.Outbound().Outbound("secondary")
	if !ok {
		t.Fatal("missing secondary outbound")
	}
	outChoices, ok := core.Outbound().Outbound("choices")
	if !ok {
		t.Fatal("missing choices outbound")
	}
	tlsA := outA.(*tlsOutbound)
	tlsB := outB.(*tlsOutbound)
	ch := outChoices.(*choices)

	// Wait for both warmers to populate at least 1 idle session.
	warmUntil := time.Now().Add(4 * time.Second)
	for time.Now().Before(warmUntil) && (tlsA.client.IdleCount() < 1 || tlsB.client.IdleCount() < 1) {
		time.Sleep(25 * time.Millisecond)
	}
	if tlsA.client.IdleCount() < 1 || tlsB.client.IdleCount() < 1 {
		t.Fatalf("warmers not ready: idleA=%d idleB=%d", tlsA.client.IdleCount(), tlsB.client.IdleCount())
	}

	echoVia := func(dialCtx context.Context, out adapter.Outbound, msg string) {
		t.Helper()
		c, err := out.DialContext(dialCtx, "tcp", M.ParseSocksaddr(tcpEcho.String()))
		labOK(t, err)
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, err = c.Write([]byte(msg))
		labOK(t, err)
		got := make([]byte, len(msg))
		_, err = io.ReadFull(c, got)
		labOK(t, err)
		if string(got) != msg {
			t.Fatalf("echo mismatch: got %q want %q", got, msg)
		}
	}

	// 1. Primary traffic hits Server A only.
	echoVia(ctx, outA, "via-primary-server-A")
	if srvA.TotalStreams() != 1 || srvB.TotalStreams() != 0 {
		t.Fatalf("expected A=1 B=0, got A=%d B=%d", srvA.TotalStreams(), srvB.TotalStreams())
	}

	// 2. Secondary traffic hits Server B only.
	echoVia(ctx, outB, "via-secondary-server-B")
	if srvA.TotalStreams() != 1 || srvB.TotalStreams() != 1 {
		t.Fatalf("expected A=1 B=1, got A=%d B=%d", srvA.TotalStreams(), srvB.TotalStreams())
	}

	// 3. Live choices dynamically route secondary vs proxy to distinct servers.
	id := "0123456789abcdef0123456789abcdef"
	ack, reason, err := ch.add("SITE " + id + " secondary dynamic-b.example.org")
	if err != nil || reason != "" || ack != id {
		t.Fatalf("choices add secondary failed: ack=%q reason=%q err=%v", ack, reason, err)
	}
	ctxB := adapter.WithContext(ctx, &adapter.InboundContext{Domain: "dynamic-b.example.org"})
	echoVia(ctxB, outChoices, "choices-to-B")
	if srvA.TotalStreams() != 1 || srvB.TotalStreams() != 2 {
		t.Fatalf("choices secondary did not hit B: A=%d B=%d", srvA.TotalStreams(), srvB.TotalStreams())
	}
	ctxA := adapter.WithContext(ctx, &adapter.InboundContext{Domain: "unlisted-default.example.org"})
	echoVia(ctxA, outChoices, "choices-default-to-A")
	if srvA.TotalStreams() != 2 || srvB.TotalStreams() != 2 {
		t.Fatalf("choices fallback did not hit A: A=%d B=%d", srvA.TotalStreams(), srvB.TotalStreams())
	}

	// 4. Refresh telemetry first and let background pre-warmers settle so stall-reset
	// isolation is not raced by step 1-3's async telemetry or idle-refill goroutines.
	_, err = tlsA.client.RefreshTelemetry(ctx)
	labOK(t, err)
	_, err = tlsB.client.RefreshTelemetry(ctx)
	labOK(t, err)
	settleUntil := time.Now().Add(3 * time.Second)
	lastOpensA := tlsA.client.PoolOpens()
	stableSince := time.Now()
	for time.Now().Before(settleUntil) {
		cur := tlsA.client.PoolOpens()
		if cur != lastOpensA || tlsA.client.IdleCount() < 1 || tlsA.client.ActiveStreams() != 0 {
			lastOpensA = cur
			stableSince = time.Now()
		} else if time.Since(stableSince) >= 150*time.Millisecond {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	// Stall reset hooks are strictly isolated between primary and secondary.
	opensABefore := tlsA.client.PoolOpens()
	idleABefore := tlsA.client.IdleCount()
	opensBBefore := tlsB.client.PoolOpens()
	core.resetSecondaryStall()
	if tlsA.client.IdleCount() < idleABefore {
		t.Fatalf("resetSecondaryStall drained primary idle pool: before=%d after=%d", idleABefore, tlsA.client.IdleCount())
	}
	waitUntil := time.Now().Add(3 * time.Second)
	for time.Now().Before(waitUntil) && tlsB.client.PoolOpens() == opensBBefore {
		time.Sleep(25 * time.Millisecond)
	}
	if tlsB.client.PoolOpens() <= opensBBefore {
		t.Fatalf("resetSecondaryStall did not re-warm secondary pool: before=%d after=%d", opensBBefore, tlsB.client.PoolOpens())
	}
	if tlsA.client.PoolOpens() != opensABefore {
		t.Fatalf("resetSecondaryStall disturbed primary pool: before=%d after=%d", opensABefore, tlsA.client.PoolOpens())
	}

	// 5. Dual telemetry snapshot over real Windows Named Pipe contains primary + secondary stats & health.

	pipeName := "XingzhouConnect-Telem-dual" + strconv.Itoa(os.Getpid()) + "cd"
	fullPath, err := windows.UTF16PtrFromString(`\\.\pipe\` + pipeName)
	labOK(t, err)
	h, err := windows.CreateNamedPipe(
		fullPath,
		windows.PIPE_ACCESS_DUPLEX,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT,
		1, 65536, 65536, 0, nil,
	)
	labOK(t, err)
	pipeFile := os.NewFile(uintptr(h), pipeName)
	defer pipeFile.Close()

	connected := make(chan error, 1)
	go func() {
		e := windows.ConnectNamedPipe(h, nil)
		if e != nil && e != windows.ERROR_PIPE_CONNECTED {
			connected <- e
			return
		}
		connected <- nil
	}()

	prov := newTelemetryProvider(time.Now().Add(-3*time.Second), core.tracker, tlsA, tlsB)
	prov.UpdateSecondaryHealth("VERIFIED", 37)
	t.Setenv(telemetryEnvVar, pipeName)
	startTelemetryIPC(ctx, prov)

	select {
	case err := <-connected:
		labOK(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("dual telemetry IPC did not connect")
	}

	_, err = pipeFile.Write([]byte("SNAPSHOT\n"))
	labOK(t, err)
	rd := bufio.NewReaderSize(pipeFile, 65536)
	line, err := rd.ReadBytes('\n')
	labOK(t, err)

	var snap TelemetrySnapshot
	labOK(t, json.Unmarshal(line, &snap))
	if snap.TLS.Port != portA || snap.TLS.ServerRev != "1.8.0" {
		t.Fatalf("unexpected primary telemetry: %+v", snap.TLS)
	}
	if snap.SecondaryTLS == nil || snap.SecondaryTLS.Port != portB || !snap.SecondaryTLS.Configured || !snap.SecondaryTLS.Ready || snap.SecondaryTLS.ServerRev != "1.8.0" {
		t.Fatalf("unexpected secondary telemetry: %+v", snap.SecondaryTLS)
	}
	if snap.SecondaryHealth != "VERIFIED" || snap.SecondaryLatencyMs != 37 {
		t.Fatalf("unexpected secondary health telemetry: health=%q ms=%d", snap.SecondaryHealth, snap.SecondaryLatencyMs)
	}
}
