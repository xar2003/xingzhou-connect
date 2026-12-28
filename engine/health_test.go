package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

func TestHealthAssessesIndependentDestinations(t *testing.T) {
	for _, c := range []struct {
		one, two, want string
		calls          int
		wantTrial      string
	}{
		{"VERIFIED", "DNS_FAILED", "VERIFIED", 1, "VERIFIED"},
		{"TLS_FAILED", "VERIFIED", "VERIFIED", 2, "VERIFIED"},
		{"TCP_FAILED", "VERIFIED", "VERIFIED", 2, "VERIFIED"},
		{"CERT_FAILED", "VERIFIED", "VERIFIED", 2, "VERIFIED"},
		{"DNS_FAILED", "VERIFIED", "VERIFIED", 2, "VERIFIED"},
		{"DNS_FAILED", "DNS_FAILED", "DNS_FAILED", 2, "DNS_FAILED"},
		{"TLS_FAILED", "DNS_FAILED", "TLS_FAILED", 2, "TLS_FAILED"},
		{"TCP_FAILED", "DNS_FAILED", "TCP_FAILED", 2, "TLS_FAILED"},
		{"TCP_FAILED", "TLS_FAILED", "TLS_FAILED", 2, "TLS_FAILED"},
		{"TLS_FAILED", "CERT_FAILED", "CERT_FAILED", 2, "TLS_FAILED"},
	} {
		peers := map[string]bool{}
		run := func(_ context.Context, s string) probeResult {
			if peers[s] {
				t.Fatal("retry on same host")
			}
			peers[s] = true
			if len(peers) == 1 {
				return probeResult{state: c.one, ms: 11}
			}
			return probeResult{state: c.two, ms: 22}
		}
		if actual := assess(context.Background(), run, nil); actual.state != c.want || len(peers) != c.calls {
			t.Fatalf("case (%s,%s): got=%s calls=%d want=%s/%d", c.one, c.two, actual.state, len(peers), c.want, c.calls)
		}
		peers = map[string]bool{}
		var buf bytes.Buffer
		actual := assess(context.Background(), run, &buf)
		if actual.state != c.want || trialState(actual.state) != c.wantTrial || len(peers) != 2 {
			t.Fatalf("qualification (%s,%s): got=%s trial=%s", c.one, c.two, actual.state, trialState(actual.state))
		}
		for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
			fields := strings.Fields(line)
			if len(fields) != 3 || fields[0] != "PROBE" || (fields[2] != "VERIFIED" && fields[2] != "DNS_FAILED" && fields[2] != "TLS_FAILED") {
				t.Fatalf("unexpected legacy trial probe line: %q", line)
			}
		}
	}
}

func makeTestCert(t *testing.T, dnsName string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: dnsName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{dnsName},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

func startFixtureServer(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				handle(conn)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestProbeHostClassificationAndFallback(t *testing.T) {
	const host = "probe.example.com"
	goodCert, goodPool := makeTestCert(t, host)
	wrongHostCert, wrongHostPool := makeTestCert(t, "other.example.com")
	_, emptyPool := makeTestCert(t, "unrelated.example.com")

	goodAddr := startFixtureServer(t, func(c net.Conn) {
		tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{goodCert}, MinVersion: tls.VersionTLS12})
		_ = tc.Handshake()
	})
	zeroByteAddr := startFixtureServer(t, func(c net.Conn) {
		// Immediate EOF with zero bytes written -> must classify as TCP_FAILED.
	})
	garbageAddr := startFixtureServer(t, func(c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(250 * time.Millisecond))
		var req [4096]byte
		_, _ = c.Read(req[:])
		_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		_, _ = io.Copy(io.Discard, c)
	})
	wrongHostAddr := startFixtureServer(t, func(c net.Conn) {
		tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{wrongHostCert}, MinVersion: tls.VersionTLS12})
		_ = tc.Handshake()
	})

	serverSelfIP := netip.MustParseAddr("1.1.1.2")
	ipGood := netip.MustParseAddr("8.8.8.8")
	ipZero := netip.MustParseAddr("8.8.4.4")
	ipGarbage := netip.MustParseAddr("9.9.9.9")
	ipWrongHost := netip.MustParseAddr("1.0.0.1")
	ipDialFail := netip.MustParseAddr("1.1.1.1")

	targets := map[netip.Addr]string{
		ipGood:      goodAddr,
		ipZero:      zeroByteAddr,
		ipGarbage:   garbageAddr,
		ipWrongHost: wrongHostAddr,
	}
	dial := func(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
		addr, ok := targets[dst.Addr]
		if !ok {
			return nil, errors.New("dial refused")
		}
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp4", addr)
	}
	lookupOf := func(ips ...netip.Addr) func(context.Context, string) ([]netip.Addr, error) {
		return func(context.Context, string) ([]netip.Addr, error) { return ips, nil }
	}
	ctx := context.Background()

	// 1. Valid TLS handshake -> VERIFIED.
	if res := probeHost(ctx, host, serverSelfIP, lookupOf(ipGood), dial, &tls.Config{RootCAs: goodPool}); res.state != "VERIFIED" || res.ms < 0 {
		t.Fatalf("expected VERIFIED, got %+v", res)
	}

	// 2. DNS error -> DNS_FAILED.
	if res := probeHost(ctx, host, serverSelfIP, func(context.Context, string) ([]netip.Addr, error) { return nil, errors.New("nxdomain") }, dial, nil); res.state != "DNS_FAILED" {
		t.Fatalf("expected DNS_FAILED, got %+v", res)
	}

	// 3. Server self-IP reflection and private IP rejected -> DNS_FAILED.
	if res := probeHost(ctx, host, serverSelfIP, lookupOf(serverSelfIP, netip.MustParseAddr("10.0.0.1")), dial, nil); res.state != "DNS_FAILED" {
		t.Fatalf("expected DNS_FAILED for reflected/private IPs, got %+v", res)
	}

	// 4. TCP dial failure -> TCP_FAILED.
	if res := probeHost(ctx, host, serverSelfIP, lookupOf(ipDialFail), dial, nil); res.state != "TCP_FAILED" {
		t.Fatalf("expected TCP_FAILED on dial error, got %+v", res)
	}

	// 5. TCP accepts then EOF with 0 bytes read -> TCP_FAILED (ReadObserverStream pattern).
	if res := probeHost(ctx, host, serverSelfIP, lookupOf(ipZero), dial, &tls.Config{RootCAs: goodPool}); res.state != "TCP_FAILED" {
		t.Fatalf("expected TCP_FAILED on 0-byte EOF, got %+v", res)
	}

	// 6. Non-TLS response (bytes read > 0, record error) -> TLS_FAILED.
	if res := probeHost(ctx, host, serverSelfIP, lookupOf(ipGarbage), dial, &tls.Config{RootCAs: goodPool}); res.state != "TLS_FAILED" {
		t.Fatalf("expected TLS_FAILED on non-TLS data, got %+v", res)
	}

	// 7. Wrong hostname certificate -> CERT_FAILED.
	if res := probeHost(ctx, host, serverSelfIP, lookupOf(ipWrongHost), dial, &tls.Config{RootCAs: wrongHostPool}); res.state != "CERT_FAILED" {
		t.Fatalf("expected CERT_FAILED on hostname mismatch, got %+v", res)
	}

	// 8. Untrusted CA certificate -> CERT_FAILED.
	if res := probeHost(ctx, host, serverSelfIP, lookupOf(ipGood), dial, &tls.Config{RootCAs: emptyPool}); res.state != "CERT_FAILED" {
		t.Fatalf("expected CERT_FAILED on untrusted CA, got %+v", res)
	}

	// 9. Multi-IP fallback: skips server self-IP, fails on dial error & 0-byte EOF & garbage, succeeds on ipGood -> VERIFIED.
	if res := probeHost(ctx, host, serverSelfIP, lookupOf(serverSelfIP, ipDialFail, ipZero, ipGarbage, ipGood), dial, &tls.Config{RootCAs: goodPool}); res.state != "VERIFIED" {
		t.Fatalf("expected VERIFIED via multi-IP fallback, got %+v", res)
	}

	// 10. Multi-IP failure keeps highest-progress state (CERT_FAILED > TLS_FAILED > TCP_FAILED).
	if res := probeHost(ctx, host, serverSelfIP, lookupOf(ipDialFail, ipGarbage, ipWrongHost), dial, &tls.Config{RootCAs: wrongHostPool}); res.state != "CERT_FAILED" {
		t.Fatalf("expected CERT_FAILED as highest-progress error, got %+v", res)
	}
}
