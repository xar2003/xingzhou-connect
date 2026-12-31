package tdtls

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
	"encoding/hex"
	"io"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

const realityTestSNI = "decoy.example.org"

// startDecoyTLS13 runs a local TLS 1.3 + HTTP/1.1 "real website" used as the
// REALITY camouflage destination. It returns its address and leaf certificate.
func startDecoyTLS13(t *testing.T) (string, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: realityTestSNI},
		DNSNames:     []string{realityTestSNI},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{"http/1.1"},
	}
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", cfg)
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
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				br := bufio.NewReader(conn)
				if _, err := http.ReadRequest(br); err != nil {
					return
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 13\r\nConnection: close\r\n\r\nreal-decoy-ok")
			}(c)
		}
	}()
	return ln.Addr().String(), der
}

type realityEnv struct {
	port    uint16
	pubB64  string
	shortID string
	pskHex  string
	decoy   []byte
}

func startRealityServer(t *testing.T) *realityEnv {
	t.Helper()
	decoyAddr, decoyCert := startDecoyTLS13(t)
	_, pubB64, privRaw, _, err := GenerateRealityKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	shortID, _, err := GenerateRealityShortID()
	if err != nil {
		t.Fatal(err)
	}
	psk := make([]byte, 32)
	_, _ = rand.Read(psk)
	srv, err := NewServer(ServerConfig{
		PSK:                psk,
		MaxSessions:        32,
		IdleTimeout:        30 * time.Second,
		AllowPrivate:       true,
		RealityPrivateKey:  privRaw,
		RealityPublicKey:   pubB64,
		RealityShortID:     shortID,
		RealityDest:        realityTestSNI + ":443",
		RealityServerNames: []string{realityTestSNI},
		RealityDialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, decoyAddr)
		},
	})
	if err != nil {
		t.Fatalf("NewServer(reality): %v", err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
		<-done
	})
	return &realityEnv{
		port:    ln.Addr().(*net.TCPAddr).AddrPort().Port(),
		pubB64:  pubB64,
		shortID: shortID,
		pskHex:  hex.EncodeToString(psk),
		decoy:   decoyCert,
	}
}

func TestRealityEndToEndHandshakeAuthStreamAndProbeFallback(t *testing.T) {
	env := startRealityServer(t)
	echo := startTCPEcho(t)

	// 1. A legitimate REALITY client authenticates and relays TCP end-to-end.
	cli, err := NewClient(ClientConfig{
		Server:           "127.0.0.1",
		ServerPort:       env.port,
		SNI:              realityTestSNI,
		RealityPublicKey: env.pubB64,
		RealityShortID:   env.shortID,
		PSKHex:           env.pskHex,
		MinIdleSessions:  0,
		MaxIdleSessions:  4,
		IdleTimeoutSec:   60,
		PaddingMin:       16,
		PaddingMax:       256,
	})
	if err != nil {
		t.Fatalf("NewClient(reality): %v", err)
	}
	defer cli.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := cli.DialTCP(ctx, Target{Addr: echo.Addr(), Port: echo.Port()})
	if err != nil {
		t.Fatalf("REALITY DialTCP failed: %v", err)
	}
	payload := bytes.Repeat([]byte("xingzhou-reality-"), 400) // 6.8 KB exercises fragmented padding
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("REALITY echo mismatch: err=%v", err)
	}
	_ = conn.Close()

	// 2. An unauthenticated active prober is transparently relayed to the real
	//    decoy: it sees the decoy's own certificate and HTTP page, nothing else.
	probe, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp4",
		net.JoinHostPort("127.0.0.1", itoa(env.port)),
		&tls.Config{ServerName: realityTestSNI, InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatalf("active probe handshake should be relayed to decoy, got: %v", err)
	}
	certs := probe.ConnectionState().PeerCertificates
	if len(certs) == 0 || !bytes.Equal(certs[0].Raw, env.decoy) {
		t.Fatal("active probe did not receive the real decoy certificate")
	}
	_ = probe.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(probe, "GET / HTTP/1.1\r\nHost: "+realityTestSNI+"\r\nConnection: close\r\n\r\n")
	body, _ := io.ReadAll(probe)
	_ = probe.Close()
	if !strings.Contains(string(body), "real-decoy-ok") || strings.Contains(strings.ToLower(string(body)), "xingzhou") {
		t.Fatalf("active probe response leaked or wrong: %q", string(body))
	}

	// 3. A wrong short ID or wrong public key never authenticates.
	_, wrongPub, _, _, _ := GenerateRealityKeyPair()
	for name, cfg := range map[string]ClientConfig{
		"wrong short id": {RealityPublicKey: env.pubB64, RealityShortID: "0123456789abcdef"},
		"wrong pubkey":   {RealityPublicKey: wrongPub, RealityShortID: env.shortID},
	} {
		cfg.Server, cfg.ServerPort, cfg.SNI, cfg.PSKHex = "127.0.0.1", env.port, realityTestSNI, env.pskHex
		cfg.MaxIdleSessions, cfg.IdleTimeoutSec = 2, 60
		bad, err := NewClient(cfg)
		if err != nil {
			t.Fatalf("%s: NewClient: %v", name, err)
		}
		bctx, bcancel := context.WithTimeout(context.Background(), 6*time.Second)
		if c, err := bad.DialTCP(bctx, Target{Addr: echo.Addr(), Port: echo.Port()}); err == nil {
			_ = c.Close()
			t.Fatalf("%s: unexpectedly authenticated", name)
		}
		bcancel()
		_ = bad.Close()
	}
}

func itoa(p uint16) string { return strconv.Itoa(int(p)) }

type recordingWriter struct{ writes [][]byte }

func (w *recordingWriter) Write(p []byte) (int, error) {
	w.writes = append(w.writes, append([]byte(nil), p...))
	return len(p), nil
}

func TestAnyTLSCoalescedFragmentPaddingDestroysClientHelloLength(t *testing.T) {
	hello := make([]byte, 517)
	_, _ = rand.Read(hello)
	sizes := map[int]bool{}
	for run := 0; run < 24; run++ {
		w := &recordingWriter{}
		if err := writeObfuscatedData(w, 0, hello, 16, 256); err != nil {
			t.Fatal(err)
		}
		if len(w.writes) < 2 {
			t.Fatalf("expected ClientHello split into >=2 coalesced writes, got %d", len(w.writes))
		}
		var stream bytes.Buffer
		for i, wr := range w.writes {
			if len(wr) < 6 || wr[0] != FrameData {
				t.Fatalf("write %d must start with FrameData", i)
			}
			dlen := int(wr[1])<<8 | int(wr[2])
			if dlen <= 0 || dlen >= len(hello) {
				t.Fatalf("write %d fragment data length %d was not split from %d", i, dlen, len(hello))
			}
			if 3+dlen >= len(wr) || wr[3+dlen] != FramePad {
				t.Fatalf("write %d missing coalesced FramePad inside same write", i)
			}
			sizes[len(wr)] = true
			stream.Write(wr)
		}
		if stream.Len() <= len(hello)+3 {
			t.Fatalf("coalesced padded stream (%d) did not exceed raw framed length (%d)", stream.Len(), len(hello)+3)
		}
		// Reassemble via the wire reader: data frames concatenate to the exact input.
		var rebuilt bytes.Buffer
		buf := make([]byte, MaxFramePayload)
		for stream.Len() > 0 {
			ftype, n, err := readFrame(&stream, buf)
			if err != nil {
				t.Fatalf("readFrame: %v", err)
			}
			if ftype == FrameData {
				rebuilt.Write(buf[:n])
			} else if ftype != FramePad {
				t.Fatalf("unexpected frame type %#x", ftype)
			}
		}
		if !bytes.Equal(rebuilt.Bytes(), hello) {
			t.Fatal("reassembled payload differs from original ClientHello")
		}
	}
	if len(sizes) < 8 {
		t.Fatalf("write sizes are not randomized enough: %d distinct", len(sizes))
	}
	// Bulk packets after the shaping window carry zero padding overhead.
	w := &recordingWriter{}
	if err := writeObfuscatedData(w, 9, hello, 16, 256); err != nil || len(w.writes) != 1 || len(w.writes[0]) != len(hello)+3 {
		t.Fatalf("bulk path should be a single unpadded frame: writes=%d err=%v", len(w.writes), err)
	}
}
