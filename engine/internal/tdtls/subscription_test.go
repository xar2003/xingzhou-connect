package tdtls

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestShareAndSubURIRoundTripAndValidation(t *testing.T) {
	psk := randomKey(t)
	tok := randomKey(t)
	pskHex := hex.EncodeToString(psk[:])
	tokHex := hex.EncodeToString(tok[:])
	pinLower := strings.Repeat("ab", 32)
	pinUpper := strings.ToUpper(pinLower)

	shareURI, err := BuildShareURI("198.51.100.25", 443, "Edge-01.Example.COM", pinLower, pskHex, "Alice 手机")
	if err != nil {
		t.Fatalf("BuildShareURI: %v", err)
	}
	wantSharePrefix := "xingzhou://tls?v=1&h=198.51.100.25&p=443&sni=edge-01.example.com&fp=" + pinUpper + "&k=" + base64.RawURLEncoding.EncodeToString(psk[:]) + "&n="
	if !strings.HasPrefix(shareURI, wantSharePrefix) {
		t.Fatalf("unexpected shareURI: %s (want prefix %s)", shareURI, wantSharePrefix)
	}

	subURI, err := BuildSubURI("203.0.113.9", 8443, "Sub.Example.COM", pinLower, tokHex, "Bob Laptop")
	if err != nil {
		t.Fatalf("BuildSubURI: %v", err)
	}
	wantSubPrefix := "xingzhou://sub?v=1&h=203.0.113.9&p=8443&sni=sub.example.com&fp=" + pinUpper + "&tok=" + base64.RawURLEncoding.EncodeToString(tok[:]) + "&n="
	if !strings.HasPrefix(subURI, wantSubPrefix) {
		t.Fatalf("unexpected subURI: %s (want prefix %s)", subURI, wantSubPrefix)
	}

	parsed, err := ParseSubURI(subURI)
	if err != nil {
		t.Fatalf("ParseSubURI: %v", err)
	}
	if parsed.Host != "203.0.113.9" || parsed.Port != 8443 || parsed.SNI != "sub.example.com" ||
		parsed.CertSHA256 != pinUpper || parsed.SubToken != tok || parsed.Name != "Bob Laptop" {
		t.Fatalf("unexpected parsed SubURIParams: %+v", parsed)
	}

	// Lowercase fp normalized uppercase; missing n allowed.
	noName := "xingzhou://sub?v=1&h=198.51.100.25&p=443&sni=a.example.com&fp=" + pinLower + "&tok=" + base64.RawURLEncoding.EncodeToString(tok[:])
	parsed2, err := ParseSubURI(noName)
	if err != nil || parsed2.CertSHA256 != pinUpper || parsed2.Name != "" {
		t.Fatalf("ParseSubURI no-name failed: %+v err=%v", parsed2, err)
	}

	// BuildShareURI / BuildSubURI negative tests.
	if _, err := BuildShareURI("127.0.0.1", 443, "a.example.com", pinUpper, pskHex, "x"); err == nil {
		t.Fatal("BuildShareURI accepted loopback")
	}
	if _, err := BuildSubURI("10.0.0.1", 443, "a.example.com", pinUpper, tokHex, "x"); err == nil {
		t.Fatal("BuildSubURI accepted private IP")
	}
	if _, err := BuildSubURI("198.51.100.1", 0, "a.example.com", pinUpper, tokHex, "x"); err == nil {
		t.Fatal("BuildSubURI accepted port 0")
	}
	if _, err := BuildSubURI("198.51.100.1", 443, "a.example.com", pinUpper, strings.Repeat("00", 32), "x"); err == nil {
		t.Fatal("BuildSubURI accepted zero token")
	}
	if _, err := BuildSubURI("198.51.100.1", 443, "a.example.com", pinUpper, tokHex, strings.Repeat("星", 41)); err == nil {
		t.Fatal("BuildSubURI accepted 41-rune name")
	}

	tokB64 := base64.RawURLEncoding.EncodeToString(tok[:])
	zeroB64 := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	badURIs := []string{
		"",
		" " + noName,
		noName + "\n",
		strings.Replace(noName, "xingzhou://", "https://", 1),
		strings.Replace(noName, "xingzhou://", "XINGZHOU://", 1),
		strings.Replace(noName, "://sub?", "://tls?", 1),
		strings.Replace(noName, "://sub?", "://sub/extra?", 1),
		strings.Replace(noName, "v=1", "v=2", 1),
		strings.Replace(noName, "198.51.100.25", "127.0.0.1", 1),
		strings.Replace(noName, "198.51.100.25", "192.168.1.5", 1),
		strings.Replace(noName, "198.51.100.25", "10.0.0.5", 1),
		strings.Replace(noName, "198.51.100.25", "172.16.0.5", 1),
		strings.Replace(noName, "198.51.100.25", "2001:db8::1", 1),
		strings.Replace(noName, "198.51.100.25", "example.com", 1),
		strings.Replace(noName, "p=443", "p=0", 1),
		strings.Replace(noName, "p=443", "p=65536", 1),
		strings.Replace(noName, "p=443", "p=0443", 1),
		strings.Replace(noName, "sni=a.example.com", "sni=localhost", 1),
		strings.Replace(noName, pinLower, "short", 1),
		strings.Replace(noName, tokB64, zeroB64, 1),
		strings.Replace(noName, tokB64, tokB64+"=", 1),
		strings.Replace(noName, tokB64, "abc", 1),
		noName + "&extra=1",
		noName + "&p=443",
		noName + "#frag",
		noName + "&n=" + strings.Repeat("a", 41),
		noName + "&n=bad%00name",
		noName + "&n=" + strings.Repeat("a", 2100),
	}
	for _, bad := range badURIs {
		if bad == noName {
			continue
		}
		if _, err := ParseSubURI(bad); err == nil {
			t.Fatalf("ParseSubURI accepted invalid URI: %q", bad)
		}
	}
}

func sendRawSubAuth(t *testing.T, addr, sni string, pin [32]byte, magic [4]byte, key [32]byte) []byte {
	t.Helper()
	uc, err := dialRawUTLS(t, addr, sni, pin)
	if err != nil {
		t.Fatalf("dialRawUTLS: %v", err)
	}
	defer uc.Close()
	cs := uc.ConnectionState()
	ekm, err := cs.ExportKeyingMaterial(EKMLabel, nil, 32)
	if err != nil {
		t.Fatalf("EKM: %v", err)
	}
	req := make([]byte, 4+32+2+32)
	copy(req[0:4], magic[:])
	copy(req[4:36], computeAuthHMAC(key[:], ekm))
	binary.BigEndian.PutUint16(req[36:38], 32)
	_, _ = rand.Read(req[38:])
	if _, err := uc.Write(req); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = uc.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp, _ := io.ReadAll(uc)
	return resp
}

func TestSubscriptionServerE2ERotationAndRevocation(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	gen, err := GenerateConfig(GenConfigParams{
		OutCert: certPath,
		OutKey:  keyPath,
		SNI:     "node-sub.xingzhou.internal",
		Server:  "127.0.0.1",
		Port:    8443,
	})
	if err != nil {
		t.Fatalf("GenerateConfig: %v", err)
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("LoadX509KeyPair: %v", err)
	}
	// Clear cert.Leaf to verify NewServer derives SNI from Certificate[0] even when Leaf is nil.
	cert.Leaf = nil

	ownerRaw, _ := hex.DecodeString(gen.PSKHex)
	var ownerPSK [32]byte
	copy(ownerPSK[:], ownerRaw)
	pinRaw, _ := hex.DecodeString(gen.CertSHA256)
	var pin [32]byte
	copy(pin[:], pinRaw)

	alicePSK := randomKey(t)
	aliceTok := randomKey(t)
	aliceTok2 := randomKey(t)
	bobPSK := randomKey(t)
	bobTok := randomKey(t)
	const (
		aliceID    = "m_0000000000a1"
		aliceLabel = "Alice Laptop"
		bobID      = "m_0000000000b2"
		bobLabel   = "Bob Phone"
	)

	srv, err := NewServer(ServerConfig{
		Cert:         cert,
		PSK:          ownerPSK[:],
		Members:      []KeyEntry{{MemberID: aliceID, Label: aliceLabel, PSK: alicePSK, SubToken: aliceTok}, {MemberID: bobID, Label: bobLabel, PSK: bobPSK, SubToken: bobTok}},
		MaxSessions:  64,
		IdleTimeout:  30 * time.Second,
		AllowPrivate: true,
		ServerPort:   8443,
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

	addr := ln.Addr().String()
	port := ln.Addr().(*net.TCPAddr).AddrPort().Port()
	sni := "node-sub.xingzhou.internal"
	env := &testEnv{
		srv:        srv,
		addr:       addr,
		port:       port,
		sni:        sni,
		certPin:    pin,
		certPinHex: gen.CertSHA256,
		psk:        ownerPSK[:],
		pskHex:     gen.PSKHex,
	}

	// 1. Active member fetches valid xingzhou-sub/v1 JSON.
	rawJSON, err := FetchSubscription(ctx, SubFetchConfig{
		Host:       "127.0.0.1",
		Port:       port,
		SNI:        sni,
		CertSHA256: gen.CertSHA256,
		SubToken:   aliceTok,
	})
	if err != nil {
		t.Fatalf("FetchSubscription alice: %v", err)
	}
	var payload SubscriptionPayload
	if err := json.Unmarshal(rawJSON, &payload); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if payload.Schema != SubSchema || payload.ServerVersion != "0.8.0" || payload.MemberID != aliceID || payload.MemberLabel != aliceLabel || len(payload.Nodes) != 1 {
		t.Fatalf("unexpected subscription payload: %+v", payload)
	}
	n := payload.Nodes[0]
	if n.ID != "node-"+aliceID || n.Name != aliceLabel || n.Protocol != "tls" || n.Host != "" || n.Port != 8443 ||
		n.SNI != sni || n.CertSHA256 != gen.CertSHA256 || n.PSKHex != hex.EncodeToString(alicePSK[:]) ||
		n.MinIdle != 3 || n.MaxIdle != 8 || n.IdleTimeoutSec != 90 || n.PaddingMin != 16 || n.PaddingMax != 256 ||
		n.MinServerRev != "1.8.0-M1" {
		t.Fatalf("unexpected subscription node: %+v", n)
	}
	if srv.ActiveSessions() != 0 || srv.TotalSessions() != 0 {
		t.Fatalf("subscription fetch touched tunnel sessions: active=%d total=%d", srv.ActiveSessions(), srv.TotalSessions())
	}

	// 2. Wrong certificate fingerprint fails with ErrSubCertMismatch before sending token.
	wrongPin := strings.Repeat("0F", 32)
	var afterHS atomic.Bool
	_, err = FetchSubscription(ctx, SubFetchConfig{
		Host:       "127.0.0.1",
		Port:       port,
		SNI:        sni,
		CertSHA256: wrongPin,
		SubToken:   aliceTok,
		DialTCP: func(dctx context.Context, _ string) (net.Conn, error) {
			c, e := net.DialTimeout("tcp4", addr, 5*time.Second)
			if e != nil {
				return nil, e
			}
			return &countingConn{Conn: c, afterHS: &afterHS}, nil
		},
	})
	if !errors.Is(err, ErrSubCertMismatch) {
		t.Fatalf("wrong pin err=%v want ErrSubCertMismatch", err)
	}
	if afterHS.Load() {
		t.Fatal("client transmitted AuthSubMagic despite cert fingerprint mismatch")
	}

	// 3. Wrong token gets nginx decoy and ErrSubAuthRejected.
	badTok := randomKey(t)
	_, err = FetchSubscription(ctx, SubFetchConfig{
		Host:       "127.0.0.1",
		Port:       port,
		SNI:        sni,
		CertSHA256: gen.CertSHA256,
		SubToken:   badTok,
	})
	if !errors.Is(err, ErrSubAuthRejected) {
		t.Fatalf("bad token err=%v want ErrSubAuthRejected", err)
	}
	if decoy := sendRawSubAuth(t, addr, sni, pin, AuthSubMagic, badTok); !strings.Contains(string(decoy), "Welcome to nginx!") {
		t.Fatalf("bad token did not receive decoy: %q", string(decoy))
	}

	// 4. Domain separation: SubToken rejected on AuthMagic; PSK & owner PSK rejected on AuthSubMagic.
	if resp := sendRawSubAuth(t, addr, sni, pin, AuthMagic, aliceTok); !strings.Contains(string(resp), "Welcome to nginx!") {
		t.Fatalf("SubToken accepted on AuthMagic: %q", string(resp))
	}
	if resp := sendRawSubAuth(t, addr, sni, pin, AuthSubMagic, alicePSK); !strings.Contains(string(resp), "Welcome to nginx!") {
		t.Fatalf("member PSK accepted on AuthSubMagic: %q", string(resp))
	}
	if resp := sendRawSubAuth(t, addr, sni, pin, AuthSubMagic, ownerPSK); !strings.Contains(string(resp), "Welcome to nginx!") {
		t.Fatalf("owner PSK accepted on AuthSubMagic: %q", string(resp))
	}
	if _, err := FetchSubscription(ctx, SubFetchConfig{
		Host: "127.0.0.1", Port: port, SNI: sni, CertSHA256: gen.CertSHA256, SubToken: ownerPSK,
	}); !errors.Is(err, ErrSubAuthRejected) {
		t.Fatalf("owner PSK FetchSubscription err=%v want ErrSubAuthRejected", err)
	}

	// 5. Open live tunnels for owner, alice, and bob.
	holdLn, closeHold := startHoldServer(t)
	defer closeHold()
	holdAP := holdLn.Addr().(*net.TCPAddr).AddrPort()
	ownerCli := newTestClient(t, env, ownerPSK)
	aliceCli := newTestClient(t, env, alicePSK)
	bobCli := newTestClient(t, env, bobPSK)

	ownerConn, err := ownerCli.DialTCP(ctx, Target{Addr: holdAP.Addr(), Port: holdAP.Port()})
	if err != nil {
		t.Fatalf("owner DialTCP: %v", err)
	}
	defer ownerConn.Close()
	aliceConn, err := aliceCli.DialTCP(ctx, Target{Addr: holdAP.Addr(), Port: holdAP.Port()})
	if err != nil {
		t.Fatalf("alice DialTCP: %v", err)
	}
	defer aliceConn.Close()
	bobConn, err := bobCli.DialTCP(ctx, Target{Addr: holdAP.Addr(), Port: holdAP.Port()})
	if err != nil {
		t.Fatalf("bob DialTCP: %v", err)
	}
	defer bobConn.Close()

	roundTrip := func(name string, c net.Conn) {
		t.Helper()
		msg := bytes.Repeat([]byte{byte(name[0])}, 64)
		if _, err := c.Write(msg); err != nil {
			t.Fatalf("%s write: %v", name, err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("%s echo failed: %v", name, err)
		}
	}
	roundTrip("owner", ownerConn)
	roundTrip("alice", aliceConn)
	roundTrip("bob", bobConn)

	// 6. Rotate Alice's SubToken: old token immediately rejected, new token works, 0 dropped tunnels!
	dropped := srv.UpdateMembers([]KeyEntry{
		{MemberID: aliceID, Label: aliceLabel, PSK: alicePSK, SubToken: aliceTok2},
		{MemberID: bobID, Label: bobLabel, PSK: bobPSK, SubToken: bobTok},
	})
	if dropped != 0 {
		t.Fatalf("rotation dropped=%d want 0", dropped)
	}
	if _, err := FetchSubscription(ctx, SubFetchConfig{
		Host: "127.0.0.1", Port: port, SNI: sni, CertSHA256: gen.CertSHA256, SubToken: aliceTok,
	}); !errors.Is(err, ErrSubAuthRejected) {
		t.Fatalf("old rotated token err=%v want ErrSubAuthRejected", err)
	}
	if _, err := FetchSubscription(ctx, SubFetchConfig{
		Host: "127.0.0.1", Port: port, SNI: sni, CertSHA256: gen.CertSHA256, SubToken: aliceTok2,
	}); err != nil {
		t.Fatalf("new rotated token failed: %v", err)
	}
	roundTrip("owner", ownerConn)
	roundTrip("alice", aliceConn)
	roundTrip("bob", bobConn)

	// 7. Revoke Alice: tunnel dropped AND SubToken immediately rejected; owner & bob stay alive!
	aliceReadErr := make(chan error, 1)
	go func() {
		var buf [32]byte
		_, e := aliceConn.Read(buf[:])
		aliceReadErr <- e
	}()
	time.Sleep(15 * time.Millisecond)

	dropped = srv.UpdateMembers([]KeyEntry{
		{MemberID: bobID, Label: bobLabel, PSK: bobPSK, SubToken: bobTok},
	})
	if dropped != 1 {
		t.Fatalf("revocation dropped=%d want 1", dropped)
	}
	select {
	case e := <-aliceReadErr:
		if e == nil {
			t.Fatal("alice blocked read returned nil after revocation")
		}
	case <-time.After(1 * time.Second):
		t.Fatal("alice tunnel was not terminated on revocation")
	}
	if _, err := FetchSubscription(ctx, SubFetchConfig{
		Host: "127.0.0.1", Port: port, SNI: sni, CertSHA256: gen.CertSHA256, SubToken: aliceTok2,
	}); !errors.Is(err, ErrSubAuthRejected) {
		t.Fatalf("revoked token err=%v want ErrSubAuthRejected", err)
	}
	roundTrip("owner", ownerConn)
	roundTrip("bob", bobConn)
	if _, err := FetchSubscription(ctx, SubFetchConfig{
		Host: "127.0.0.1", Port: port, SNI: sni, CertSHA256: gen.CertSHA256, SubToken: bobTok,
	}); err != nil {
		t.Fatalf("bob subscription failed after alice revocation: %v", err)
	}
}

type countingConn struct {
	net.Conn
	afterHS *atomic.Bool
}

func (c *countingConn) Write(p []byte) (int, error) {
	// TLS 1.3 ApplicationData records start with 0x17; AuthSubMagic + MAC + pad is >= 70 bytes on wire.
	if len(p) >= 60 && p[0] == 0x17 {
		c.afterHS.Store(true)
	}
	return c.Conn.Write(p)
}
