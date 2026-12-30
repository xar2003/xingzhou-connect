package tdtls

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	utls "github.com/metacubex/utls"
)

type testEnv struct {
	srv        *Server
	addr       string
	port       uint16
	sni        string
	certPin    [32]byte
	certPinHex string
	psk        []byte
	pskHex     string
}

func startTestServer(t *testing.T, allowPrivate bool) *testEnv {
	t.Helper()
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	pskPath := filepath.Join(dir, "psk.hex")
	clientJSON := filepath.Join(dir, "tls-nodes.json")

	res, err := GenerateConfig(GenConfigParams{
		OutCert:       certPath,
		OutKey:        keyPath,
		OutPSK:        pskPath,
		OutClientJSON: clientJSON,
		SNI:           "node-01.xingzhou.internal",
		Server:        "127.0.0.1",
		Port:          443,
	})
	if err != nil {
		t.Fatalf("GenerateConfig: %v", err)
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("LoadX509KeyPair: %v", err)
	}
	psk, err := hex.DecodeString(res.PSKHex)
	if err != nil {
		t.Fatalf("decode psk: %v", err)
	}
	pinBytes, err := hex.DecodeString(res.CertSHA256)
	if err != nil || len(pinBytes) != 32 {
		t.Fatalf("decode cert pin: %v", err)
	}
	var pin [32]byte
	copy(pin[:], pinBytes)

	srv, err := NewServer(ServerConfig{
		Cert:         cert,
		PSK:          psk,
		MaxSessions:  64,
		IdleTimeout:  30 * time.Second,
		AllowPrivate: allowPrivate,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
		<-done
	})

	ap := ln.Addr().(*net.TCPAddr).AddrPort()
	return &testEnv{
		srv:        srv,
		addr:       ln.Addr().String(),
		port:       ap.Port(),
		sni:        "node-01.xingzhou.internal",
		certPin:    pin,
		certPinHex: res.CertSHA256,
		psk:        psk,
		pskHex:     res.PSKHex,
	}
}

func startTCPEcho(t *testing.T) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp echo: %v", err)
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
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).AddrPort()
}

func startUDPEcho(t *testing.T) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("udp echo: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteToUDP(buf[:n], from)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).AddrPort()
}

func dialRawUTLS(t *testing.T, addr, sni string, expectedPin [32]byte) (*utls.UConn, error) {
	t.Helper()
	raw, err := net.DialTimeout("tcp4", addr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	cfg := &utls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
		MinVersion:         utls.VersionTLS13,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("no peer cert")
			}
			got := sha256.Sum256(rawCerts[0])
			if subtle.ConstantTimeCompare(got[:], expectedPin[:]) != 1 {
				return errors.New("pin mismatch")
			}
			return nil
		},
	}
	uc := utls.UClient(raw, cfg, utls.HelloChrome_Auto)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := uc.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	if uc.ConnectionState().Version == utls.VersionTLS13 {
		cfg.Renegotiation = utls.RenegotiateNever
	}
	return uc, nil
}

func TestClientPoolEndToEndTCPUDPAndTelem(t *testing.T) {
	env := startTestServer(t, true)
	tcpEcho := startTCPEcho(t)
	udpEcho := startUDPEcho(t)

	cli, err := NewClient(ClientConfig{
		Server:          "127.0.0.1",
		ServerPort:      env.port,
		SNI:             env.sni,
		CertSHA256:      env.certPinHex,
		PSKHex:          env.pskHex,
		MinIdleSessions: 3,
		MaxIdleSessions: 8,
		IdleTimeoutSec:  90,
		PaddingMin:      16,
		PaddingMax:      256,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	cli.StartWarmer()
	defer cli.Close()

	// Wait for warmer to populate idle sessions.
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) && cli.IdleCount() < 3 {
		time.Sleep(25 * time.Millisecond)
	}
	if cli.IdleCount() < 1 {
		t.Fatalf("warmer did not open idle sessions: idle=%d", cli.IdleCount())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. Sequential 5-stream TCP reuse over pooled TLS sessions.
	hitsBefore := cli.PoolHits()
	for i, sz := range []int{1, 513, 32768, 65537, 131072} {
		c, err := cli.DialTCP(ctx, Target{Addr: tcpEcho.Addr(), Port: tcpEcho.Port()})
		if err != nil {
			t.Fatalf("DialTCP %d: %v", i, err)
		}
		payload := make([]byte, sz)
		_, _ = rand.Read(payload)
		wErr := make(chan error, 1)
		go func() {
			_, e := io.Copy(c, bytes.NewReader(payload))
			if cw, ok := c.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
			wErr <- e
		}()
		got, err := io.ReadAll(c)
		if err != nil {
			t.Fatalf("ReadAll %d: %v", i, err)
		}
		if err := <-wErr; err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
		_ = c.Close()
		if !bytes.Equal(got, payload) {
			t.Fatalf("echo mismatch stream %d", i)
		}
	}
	if delta := cli.PoolHits() - hitsBefore; delta < 5 {
		t.Fatalf("expected >= 5 pool hits, got %d", delta)
	}

	// 2. Concurrent 4-stream parallel TCP.
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := cli.DialTCP(ctx, Target{Addr: tcpEcho.Addr(), Port: tcpEcho.Port()})
			if err != nil {
				errs <- err
				return
			}
			payload := make([]byte, 128*1024)
			_, _ = rand.Read(payload)
			wErr := make(chan error, 1)
			go func() {
				_, e := io.Copy(c, bytes.NewReader(payload))
				if cw, ok := c.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
				wErr <- e
			}()
			got, rerr := io.ReadAll(c)
			_ = c.Close()
			if rerr != nil {
				errs <- rerr
				return
			}
			if we := <-wErr; we != nil {
				errs <- we
				return
			}
			if !bytes.Equal(got, payload) {
				errs <- io.ErrUnexpectedEOF
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("parallel stream failed: %v", err)
	}

	// 3. UDP-over-TCP round trip + clean session return.
	pc, err := cli.OpenUDP(ctx, Target{Addr: udpEcho.Addr(), Port: udpEcho.Port()})
	if err != nil {
		t.Fatalf("OpenUDP: %v", err)
	}
	for i := 0; i < 6; i++ {
		msg := make([]byte, 64+i*120)
		_, _ = rand.Read(msg)
		_ = pc.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := pc.WriteTo(msg, net.UDPAddrFromAddrPort(udpEcho)); err != nil {
			t.Fatalf("UDP WriteTo %d: %v", i, err)
		}
		buf := make([]byte, 4096)
		n, from, err := pc.ReadFrom(buf)
		if err != nil || n != len(msg) || from.String() != udpEcho.String() || !bytes.Equal(buf[:n], msg) {
			t.Fatalf("UDP echo %d failed: n=%d from=%v err=%v", i, n, from, err)
		}
	}
	_ = pc.Close()

	// 4. Server telemetry CMD_TELEM reports server_rev = "1.8.0".
	telem, err := cli.RefreshTelemetry(ctx)
	if err != nil {
		t.Fatalf("RefreshTelemetry: %v", err)
	}
	if telem.ServerRev != ServerRev || telem.CC == "" || telem.RmemMax <= 0 {
		t.Fatalf("unexpected server telemetry: %+v", telem)
	}
	st := cli.Stats()
	if !st.Configured || !st.Ready || !st.ServerTelemOK || st.ServerRev != "1.8.0" {
		t.Fatalf("unexpected client stats: %+v", st)
	}
	if cli.ActiveStreams() != 0 {
		t.Fatalf("activeStreams leak: %d", cli.ActiveStreams())
	}
}

func TestWrongCertPinAndZeroPaddingBounds(t *testing.T) {
	env := startTestServer(t, true)
	tcpEcho := startTCPEcho(t)

	// Wrong cert pin rejected.
	badPin := "00" + env.certPinHex[2:]
	if badPin == env.certPinHex {
		badPin = "FF" + env.certPinHex[2:]
	}
	badCli, err := NewClient(ClientConfig{
		Server:          "127.0.0.1",
		ServerPort:      env.port,
		SNI:             env.sni,
		CertSHA256:      badPin,
		PSKHex:          env.pskHex,
		MinIdleSessions: 0,
		MaxIdleSessions: 1,
		IdleTimeoutSec:  30,
	})
	if err != nil {
		t.Fatalf("NewClient badPin: %v", err)
	}
	defer badCli.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if c, err := badCli.DialTCP(ctx, Target{Addr: tcpEcho.Addr(), Port: tcpEcho.Port()}); err == nil {
		_ = c.Close()
		t.Fatal("wrong cert pin was accepted")
	}

	// PaddingMin=0, PaddingMax=0 still clamps auth padding to [16, 512] so live server accepts it!
	zeroPadCli, err := NewClient(ClientConfig{
		Server:          "127.0.0.1",
		ServerPort:      env.port,
		SNI:             env.sni,
		CertSHA256:      env.certPinHex,
		PSKHex:          env.pskHex,
		MinIdleSessions: 0,
		MaxIdleSessions: 2,
		IdleTimeoutSec:  30,
		PaddingMin:      0,
		PaddingMax:      0,
	})
	if err != nil {
		t.Fatalf("NewClient zeroPad: %v", err)
	}
	defer zeroPadCli.Close()
	c, err := zeroPadCli.DialTCP(context.Background(), Target{Addr: tcpEcho.Addr(), Port: tcpEcho.Port()})
	if err != nil {
		t.Fatalf("zero-padding client failed auth: %v", err)
	}
	msg := []byte("hello-zero-pad")
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("zero-pad echo failed: %v", err)
	}
	_ = c.Close()
}

func TestActiveProbeDecoyAndSSRFBlock(t *testing.T) {
	// Default server (AllowPrivate: false) blocks loopback/private targets!
	env := startTestServer(t, false)
	tcpEcho := startTCPEcho(t)

	checkDecoy := func(t *testing.T, resp string) {
		t.Helper()
		if !strings.HasPrefix(resp, "HTTP/1.1 200 OK\r\n") ||
			!strings.Contains(resp, "Server: nginx/1.24.0") ||
			!strings.Contains(resp, "Welcome to nginx!") {
			t.Fatalf("unexpected decoy: %q", resp)
		}
	}

	t.Run("HTTPGetProbe", func(t *testing.T) {
		uc, err := dialRawUTLS(t, env.addr, env.sni, env.certPin)
		if err != nil {
			t.Fatal(err)
		}
		defer uc.Close()
		_, _ = uc.Write([]byte("GET / HTTP/1.1\r\nHost: node-01.xingzhou.internal\r\nConnection: close\r\n\r\n"))
		_ = uc.SetReadDeadline(time.Now().Add(3 * time.Second))
		body, _ := io.ReadAll(uc)
		checkDecoy(t, string(body))
	})

	t.Run("WrongPSKDecoy", func(t *testing.T) {
		uc, err := dialRawUTLS(t, env.addr, env.sni, env.certPin)
		if err != nil {
			t.Fatal(err)
		}
		defer uc.Close()
		badPSK := append([]byte(nil), env.psk...)
		badPSK[0] ^= 0x55
		cs := uc.ConnectionState()
		ekm, err := cs.ExportKeyingMaterial(EKMLabel, nil, 32)
		if err != nil {
			t.Fatal(err)
		}
		mac := computeAuthHMAC(badPSK, ekm)
		req := make([]byte, 4+32+2+32)
		copy(req[0:4], AuthMagic[:])
		copy(req[4:36], mac)
		binary.BigEndian.PutUint16(req[36:38], 32)
		_, _ = rand.Read(req[38:])
		_, _ = uc.Write(req)
		_ = uc.SetReadDeadline(time.Now().Add(3 * time.Second))
		body, _ := io.ReadAll(uc)
		checkDecoy(t, string(body))
	})

	t.Run("SSRFPrivateBlockedByDefault", func(t *testing.T) {
		cli, err := NewClient(ClientConfig{
			Server:          "127.0.0.1",
			ServerPort:      env.port,
			SNI:             env.sni,
			CertSHA256:      env.certPinHex,
			PSKHex:          env.pskHex,
			MinIdleSessions: 0,
			MaxIdleSessions: 2,
			IdleTimeoutSec:  30,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer cli.Close()
		if c, err := cli.DialTCP(context.Background(), Target{Addr: tcpEcho.Addr(), Port: tcpEcho.Port()}); err == nil {
			_ = c.Close()
			t.Fatal("SSRF loopback dial was not blocked when AllowPrivate=false")
		}
	})
}

func TestGenConfigOutput(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	pskPath := filepath.Join(dir, "psk.hex")
	clientPath := filepath.Join(dir, "tls-nodes.json")

	// Use RFC 5737 documentation IP only.
	res, err := GenerateConfig(GenConfigParams{
		OutCert:       certPath,
		OutKey:        keyPath,
		OutPSK:        pskPath,
		OutClientJSON: clientPath,
		SNI:           "node-01.xingzhou.internal",
		Server:        "198.51.100.10",
		Port:          443,
	})
	if err != nil {
		t.Fatalf("GenerateConfig: %v", err)
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("invalid cert PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if cert.SignatureAlgorithm != x509.ECDSAWithSHA256 {
		t.Fatalf("expected ECDSA-P256 SHA256, got %v", cert.SignatureAlgorithm)
	}
	sum := sha256.Sum256(cert.Raw)
	wantPin := strings.ToUpper(hex.EncodeToString(sum[:]))
	if res.CertSHA256 != wantPin {
		t.Fatalf("pin mismatch: got %s want %s", res.CertSHA256, wantPin)
	}

	rawJSON, err := os.ReadFile(clientPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc ClientNodesFile
	if err := json.Unmarshal(rawJSON, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Schema != "xingzhou-contract/v1" || len(doc.Nodes) != 1 {
		t.Fatalf("unexpected doc: %+v", doc)
	}
	n := doc.Nodes[0]
	if n.CertSHA256 != wantPin || n.PSKHex != res.PSKHex || n.Server != "198.51.100.10" || n.Port != 443 || n.MinServerRev != ServerRev {
		t.Fatalf("unexpected node: %+v", n)
	}
}

func buildTestRTA(rtaType uint16, payload []byte) []byte {
	rawLen := 4 + len(payload)
	aligned := nlAlign4(rawLen)
	buf := make([]byte, aligned)
	binary.NativeEndian.PutUint16(buf[0:2], uint16(rawLen))
	binary.NativeEndian.PutUint16(buf[2:4], rtaType)
	copy(buf[4:], payload)
	return buf
}

func TestParseNetlinkFqDropped(t *testing.T) {
	// Construct a synthetic RTM_NEWQDISC message for ifindex=2 with kind="fq" and
	// TCA_STATS2 -> TCA_STATS_QUEUE drops=42, plus a non-fq qdisc that must be ignored.
	queueStats := make([]byte, 20)
	binary.NativeEndian.PutUint32(queueStats[8:12], 42) // drops = 42
	stats2 := buildTestRTA(tcaStats2, buildTestRTA(tcaStatsQueue, queueStats))
	kindFQ := buildTestRTA(tcaKind, []byte("fq\x00"))

	makeMsg := func(ifIdx uint32, attrs ...[]byte) []byte {
		var body []byte
		tc := make([]byte, tcMsgLen)
		binary.NativeEndian.PutUint32(tc[4:8], ifIdx)
		body = append(body, tc...)
		for _, a := range attrs {
			body = append(body, a...)
		}
		total := nlMsgHdrLen + len(body)
		hdr := make([]byte, nlMsgHdrLen)
		binary.NativeEndian.PutUint32(hdr[0:4], uint32(total))
		binary.NativeEndian.PutUint16(hdr[4:6], nlMsgTypeNewQdisc)
		out := append(hdr, body...)
		for len(out)%4 != 0 {
			out = append(out, 0)
		}
		return out
	}

	kindPrio := buildTestRTA(tcaKind, []byte("pfifo_fast\x00"))
	otherDrops := make([]byte, 20)
	binary.NativeEndian.PutUint32(otherDrops[8:12], 999)
	otherStats2 := buildTestRTA(tcaStats2, buildTestRTA(tcaStatsQueue, otherDrops))

	var stream []byte
	stream = append(stream, makeMsg(2, kindPrio, otherStats2)...)
	stream = append(stream, makeMsg(3, kindFQ, stats2)...) // wrong ifindex
	stream = append(stream, makeMsg(2, kindFQ, stats2)...) // matching fq on ifindex=2

	got, ok := parseNetlinkFqDropped(stream, 2)
	if !ok || got != 42 {
		t.Fatalf("parseNetlinkFqDropped got=%d ok=%v want=42/true", got, ok)
	}
}

type stallableConn struct {
	net.Conn
	stall  atomic.Bool
	closed atomic.Bool

	mu           sync.Mutex
	readDeadline time.Time
	wakeCh       chan struct{}
	closeCh      chan struct{}
	closeOnce    sync.Once
}

func newStallableConn(c net.Conn) *stallableConn {
	return &stallableConn{
		Conn:    c,
		wakeCh:  make(chan struct{}),
		closeCh: make(chan struct{}),
	}
}

func (s *stallableConn) notifyDeadline() {
	close(s.wakeCh)
	s.wakeCh = make(chan struct{})
}

func (s *stallableConn) SetDeadline(t time.Time) error {
	s.mu.Lock()
	s.readDeadline = t
	s.notifyDeadline()
	s.mu.Unlock()
	return s.Conn.SetDeadline(t)
}

func (s *stallableConn) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	s.readDeadline = t
	s.notifyDeadline()
	s.mu.Unlock()
	return s.Conn.SetReadDeadline(t)
}

func (s *stallableConn) Write(p []byte) (int, error) {
	if s.closed.Load() {
		return 0, net.ErrClosed
	}
	if s.stall.Load() {
		// Simulate a half-open TCP socket: client writes succeed into kernel send
		// buffer while the remote side never acknowledges or replies.
		return len(p), nil
	}
	return s.Conn.Write(p)
}

func (s *stallableConn) Read(p []byte) (int, error) {
	if !s.stall.Load() {
		return s.Conn.Read(p)
	}
	for {
		s.mu.Lock()
		dl := s.readDeadline
		wake := s.wakeCh
		s.mu.Unlock()

		var timerCh <-chan time.Time
		var timer *time.Timer
		if !dl.IsZero() {
			wait := time.Until(dl)
			if wait <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(wait)
			timerCh = timer.C
		}
		select {
		case <-s.closeCh:
			if timer != nil {
				timer.Stop()
			}
			return 0, net.ErrClosed
		case <-timerCh:
			return 0, os.ErrDeadlineExceeded
		case <-wake:
			if timer != nil {
				timer.Stop()
			}
		}
	}
}

func (s *stallableConn) Close() error {
	s.closed.Store(true)
	s.closeOnce.Do(func() {
		close(s.closeCh)
	})
	return s.Conn.Close()
}

func TestDialTCPHalfOpenPooledSessionEvictionAndRecovery(t *testing.T) {
	env := startTestServer(t, true)
	tcpEcho := startTCPEcho(t)

	for _, tc := range []struct {
		name    string
		timeout time.Duration
		minWant time.Duration
		maxWant time.Duration
	}{
		{
			name:    "5s_probe_budget_caps_pool_at_2200ms",
			timeout: 5 * time.Second,
			minWant: 1900 * time.Millisecond,
			maxWant: 3600 * time.Millisecond,
		},
		{
			name:    "1s_short_budget_caps_pool_at_600ms_floor",
			timeout: 1100 * time.Millisecond,
			minWant: 450 * time.Millisecond,
			maxWant: 1050 * time.Millisecond,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dials atomic.Int32
			var firstConn *stallableConn
			var firstMu sync.Mutex

			cli, err := NewClient(ClientConfig{
				Server:          "127.0.0.1",
				ServerPort:      env.port,
				SNI:             env.sni,
				CertSHA256:      env.certPinHex,
				PSKHex:          env.pskHex,
				MinIdleSessions: 0,
				MaxIdleSessions: 4,
				IdleTimeoutSec:  90,
				PaddingMin:      16,
				PaddingMax:      64,
				DialTCP: func(ctx context.Context, addr string) (net.Conn, error) {
					d := net.Dialer{Timeout: 5 * time.Second}
					raw, err := d.DialContext(ctx, "tcp4", addr)
					if err != nil {
						return nil, err
					}
					if dials.Add(1) == 1 {
						sc := newStallableConn(raw)
						firstMu.Lock()
						firstConn = sc
						firstMu.Unlock()
						return sc, nil
					}
					return raw, nil
				},
			})
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			defer cli.Close()

			// Suppress initial async telemetry refresh so it never steals the seeded half-open session
			// between putIdle() and DialTCP() on loaded CI runners.
			cli.telemMu.Lock()
			cli.srvTelemOK = true
			cli.telemMu.Unlock()

			// Populate a real authenticated TLS 1.3 session in the idle pool, then freeze it half-open.
			seedCtx, seedCancel := context.WithTimeout(context.Background(), 5*time.Second)
			sess, err := cli.openSession(seedCtx)
			seedCancel()
			if err != nil {
				t.Fatalf("seed openSession: %v", err)
			}
			cli.putIdle(sess)
			if cli.IdleCount() != 1 {
				t.Fatalf("expected 1 idle session, got %d", cli.IdleCount())
			}

			firstMu.Lock()
			stalled := firstConn
			firstMu.Unlock()
			if stalled == nil {
				t.Fatal("missing first stallable conn")
			}
			stalled.stall.Store(true)

			start := time.Now()
			ctx, cancel := context.WithTimeout(context.Background(), tc.timeout)
			defer cancel()
			conn, err := cli.DialTCP(ctx, Target{Addr: tcpEcho.Addr(), Port: tcpEcho.Port()})
			elapsed := time.Since(start)
			if err != nil {
				t.Fatalf("DialTCP did not recover from half-open pooled session (elapsed=%v): %v", elapsed, err)
			}
			defer conn.Close()

			if elapsed < tc.minWant || elapsed > tc.maxWant {
				t.Fatalf("recovery elapsed=%v outside expected [%v, %v]", elapsed, tc.minWant, tc.maxWant)
			}
			if !stalled.closed.Load() {
				t.Fatal("dead half-open pooled session was not closed/evicted")
			}
			if cli.PoolHits() < 1 || cli.PoolOpens() != 2 || dials.Load() != 2 {
				t.Fatalf("unexpected counters: hits=%d opens=%d dials=%d", cli.PoolHits(), cli.PoolOpens(), dials.Load())
			}

			msg := []byte("recovered-after-half-open-pool")
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := conn.Write(msg); err != nil {
				t.Fatalf("write recovered stream: %v", err)
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, msg) {
				t.Fatalf("echo on recovered stream failed: got=%q err=%v", got, err)
			}
		})
	}
}
