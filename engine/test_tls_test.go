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
