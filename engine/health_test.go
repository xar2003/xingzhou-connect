package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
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

func TestControlLoopStallSelfHealResetCadence(t *testing.T) {
	oldSteady, oldRetry := healthSteadyInterval, healthRetryInterval
	healthSteadyInterval = 25 * time.Millisecond
	healthRetryInterval = 25 * time.Millisecond
	defer func() {
		healthSteadyInterval = oldSteady
		healthRetryInterval = oldRetry
	}()

	p := profile{Mode: flavor, Default: "proxy", DNS: "1.1.1.1"}
	cfg := obj{
		"log":       obj{"disabled": true},
		"dns":       obj{"servers": []obj{{"type": "local", "tag": "lan-dns"}}, "final": "lan-dns"},
		"outbounds": []obj{{"type": "direct", "tag": "direct"}, {"type": "direct", "tag": "proxy"}, {"type": "xz-choices", "tag": "choices"}},
		"route":     obj{"final": "direct"},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	core, err := createConfigured(ctx, p, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer core.Close()
	if err := core.Start(); err != nil {
		t.Fatal(err)
	}

	// Sequence: fail(1)->0, fail(2)->1, fail(3)->1, fail(4)->2, VERIFIED->reset counter(2), fail(1)->2, fail(2)->3.
	seq := []probeResult{
		{state: "DNS_FAILED", ms: 5000},
		{state: "DNS_FAILED", ms: 5000},
		{state: "TCP_FAILED", ms: 1200},
		{state: "DNS_FAILED", ms: 5000},
		{state: "VERIFIED", ms: 42},
		{state: "DNS_FAILED", ms: 5000},
		{state: "TLS_FAILED", ms: 900},
	}
	wantResets := []int32{0, 1, 1, 2, 2, 2, 3}

	var idx atomic.Int32
	var resets atomic.Int32
	check := func(_ context.Context) probeResult {
		i := int(idx.Add(1)) - 1
		if i < len(seq) {
			return seq[i]
		}
		return probeResult{state: "VERIFIED", ms: 10}
	}

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	errCh := make(chan error, 1)
	go func() {
		errCh <- controlLoop(ctx, cancel, bufio.NewReader(inR), outW, core.Box, check, controlHooks{
			onStallReset: func() {
				resets.Add(1)
			},
		})
		_ = outW.Close()
	}()

	lines := make(chan string, 32)
	go func() {
		sc := bufio.NewScanner(outR)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()

	nextLine := func() string {
		t.Helper()
		select {
		case line, ok := <-lines:
			if !ok {
				t.Fatal("stdout closed unexpectedly")
			}
			return line
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for controlLoop output")
			return ""
		}
	}

	if got := nextLine(); got != "STARTED "+flavor {
		t.Fatalf("got %q want STARTED %s", got, flavor)
	}
	for i, want := range seq {
		got := nextLine()
		expectLine := fmt.Sprintf("HEALTH %s %s %d", flavor, want.state, want.ms)
		if got != expectLine {
			t.Fatalf("step %d: got %q want %q", i, got, expectLine)
		}
		if r := resets.Load(); r != wantResets[i] {
			t.Fatalf("step %d (%s): resets=%d want %d", i, want.state, r, wantResets[i])
		}
	}

	_ = inW.Close()
	if err := <-errCh; err != nil {
		t.Fatalf("controlLoop error: %v", err)
	}
}

func TestSecondaryHealthLoopIsolationAndReset(t *testing.T) {
	oldSteady, oldSecRetry := healthSteadyInterval, secondaryHealthRetryInterval
	healthSteadyInterval = 20 * time.Millisecond
	secondaryHealthRetryInterval = 20 * time.Millisecond
	defer func() {
		healthSteadyInterval = oldSteady
		secondaryHealthRetryInterval = oldSecRetry
	}()

	seq := []probeResult{
		{state: "DNS_FAILED", ms: 4000},
		{state: "DNS_FAILED", ms: 4000},
		{state: "VERIFIED", ms: 55},
		{state: "TCP_FAILED", ms: 800},
		{state: "TCP_FAILED", ms: 850},
	}
	wantResets := []int32{0, 1, 1, 1, 2}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var idx atomic.Int32
	var resets atomic.Int32
	type stepObs struct {
		res    probeResult
		resets int32
	}
	obsCh := make(chan stepObs, len(seq)+2)

	done := make(chan struct{})
	go func() {
		defer close(done)
		runSecondaryHealthLoop(
			ctx,
			nil,
			func(_ context.Context) probeResult {
				i := int(idx.Add(1)) - 1
				if i < len(seq) {
					return seq[i]
				}
				cancel()
				return probeResult{state: "VERIFIED", ms: 1}
			},
			func(res probeResult) {
				obsCh <- stepObs{res: res, resets: resets.Load()}
				if int(idx.Load()) >= len(seq) {
					cancel()
				}
			},
			func() {
				resets.Add(1)
			},
		)
	}()

	for i, want := range seq {
		select {
		case obs := <-obsCh:
			if obs.res != want || obs.resets != wantResets[i] {
				t.Fatalf("step %d: got res=%+v resets=%d want res=%+v resets=%d", i, obs.res, obs.resets, want, wantResets[i])
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out at secondary health step %d", i)
		}
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("secondary health loop did not exit on cancel")
	}
}

func TestManualProbeTriggersBothPrimaryAndSecondary(t *testing.T) {
	oldSteady, oldRetry, oldSecRetry := healthSteadyInterval, healthRetryInterval, secondaryHealthRetryInterval
	healthSteadyInterval = 5 * time.Second
	healthRetryInterval = 5 * time.Second
	secondaryHealthRetryInterval = 5 * time.Second
	defer func() {
		healthSteadyInterval = oldSteady
		healthRetryInterval = oldRetry
		secondaryHealthRetryInterval = oldSecRetry
	}()

	p := profile{Mode: flavor, Default: "proxy", DNS: "1.1.1.1"}
	cfg := obj{
		"log":       obj{"disabled": true},
		"dns":       obj{"servers": []obj{{"type": "local", "tag": "lan-dns"}}, "final": "lan-dns"},
		"outbounds": []obj{{"type": "direct", "tag": "direct"}, {"type": "direct", "tag": "proxy"}, {"type": "xz-choices", "tag": "choices"}},
		"route":     obj{"final": "direct"},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	core, err := createConfigured(ctx, p, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer core.Close()
	if err := core.Start(); err != nil {
		t.Fatal(err)
	}

	secTrigger := make(chan struct{}, 1)
	secObs := make(chan probeResult, 8)
	var secCalls atomic.Int32
	secDone := make(chan struct{})
	go func() {
		defer close(secDone)
		runSecondaryHealthLoop(
			ctx,
			secTrigger,
			func(_ context.Context) probeResult {
				n := secCalls.Add(1)
				return probeResult{state: "VERIFIED", ms: int64(20 + n)}
			},
			func(res probeResult) {
				secObs <- res
			},
			nil,
		)
	}()

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	var priCalls atomic.Int32
	errCh := make(chan error, 1)
	go func() {
		errCh <- controlLoop(
			ctx,
			cancel,
			bufio.NewReader(inR),
			outW,
			core.Box,
			func(_ context.Context) probeResult {
				n := priCalls.Add(1)
				return probeResult{state: "VERIFIED", ms: int64(10 + n)}
			},
			controlHooks{
				onManualProbe: func() {
					select {
					case secTrigger <- struct{}{}:
					default:
					}
				},
			},
		)
		_ = outW.Close()
	}()

	lines := make(chan string, 16)
	go func() {
		sc := bufio.NewScanner(outR)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()

	readLine := func() string {
		t.Helper()
		select {
		case l := <-lines:
			return l
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for stdout")
			return ""
		}
	}

	if got := readLine(); got != "STARTED "+flavor {
		t.Fatalf("got %q want STARTED", got)
	}
	// Initial startup probes fire immediately for both primary and secondary.
	if got := readLine(); got != fmt.Sprintf("HEALTH %s VERIFIED 11", flavor) {
		t.Fatalf("initial primary health=%q", got)
	}
	select {
	case s1 := <-secObs:
		if s1.state != "VERIFIED" || s1.ms != 21 {
			t.Fatalf("initial secondary health=%+v", s1)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("secondary did not run startup probe immediately")
	}

	// Send manual PROBE while both loops are sleeping on 5s steady interval.
	tStart := time.Now()
	if _, err := io.WriteString(inW, "PROBE\n"); err != nil {
		t.Fatal(err)
	}
	if got := readLine(); got != fmt.Sprintf("HEALTH %s VERIFIED 12", flavor) {
		t.Fatalf("manual primary health=%q", got)
	}
	select {
	case s2 := <-secObs:
		if s2.state != "VERIFIED" || s2.ms != 22 {
			t.Fatalf("manual secondary health=%+v", s2)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("manual PROBE did not trigger secondary probe")
	}
	if elapsed := time.Since(tStart); elapsed >= 1500*time.Millisecond {
		t.Fatalf("manual PROBE was not immediate: %v", elapsed)
	}

	_ = inW.Close()
	if err := <-errCh; err != nil {
		t.Fatalf("controlLoop error: %v", err)
	}
	select {
	case <-secDone:
	case <-time.After(2 * time.Second):
		t.Fatal("secondary health loop did not stop on shutdown")
	}
}
