package tdtls

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func randomKey(t *testing.T) [32]byte {
	t.Helper()
	var k [32]byte
	if _, err := rand.Read(k[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return k
}

func TestKeyRingVerifyConstantTimeAndBounds(t *testing.T) {
	ownerPSK := randomKey(t)
	var active []KeyEntry
	for i := 0; i < MaxActiveMembers+4; i++ {
		active = append(active, KeyEntry{
			MemberID: fmt.Sprintf("m_%012x", i+1),
			PSK:      randomKey(t),
		})
	}
	// Duplicate ID, owner ID override, and zero PSK must all be ignored.
	zeroEntry := KeyEntry{MemberID: "m_00000000ffff"}
	dupEntry := KeyEntry{MemberID: active[0].MemberID, PSK: randomKey(t)}
	ownerOverride := KeyEntry{MemberID: OwnerMemberID, PSK: randomKey(t)}

	input := append([]KeyEntry{zeroEntry, ownerOverride}, active...)
	input = append(input, dupEntry)
	ring := newKeyRing(ownerPSK, input)
	if len(ring.entries) != 1+MaxActiveMembers {
		t.Fatalf("entries=%d want %d", len(ring.entries), 1+MaxActiveMembers)
	}

	ekm := []byte("0123456789abcdef0123456789abcdef")

	// Owner key matches owner slot.
	id, ok := ring.Verify(ekm, computeAuthHMAC(ownerPSK[:], ekm))
	if !ok || id != OwnerMemberID {
		t.Fatalf("owner verify got=(%q,%v)", id, ok)
	}
	// Overridden owner PSK must NOT match.
	if id, ok := ring.Verify(ekm, computeAuthHMAC(ownerOverride.PSK[:], ekm)); ok || id != "" {
		t.Fatalf("owner override accepted: (%q,%v)", id, ok)
	}
	// First 16 active entries match their exact member IDs.
	for i := 0; i < MaxActiveMembers; i++ {
		gotID, ok := ring.Verify(ekm, computeAuthHMAC(active[i].PSK[:], ekm))
		if !ok || gotID != active[i].MemberID {
			t.Fatalf("slot %d got=(%q,%v) want=%q", i, gotID, ok, active[i].MemberID)
		}
	}
	// Entries beyond MaxActiveMembers are dropped.
	for i := MaxActiveMembers; i < len(active); i++ {
		if gotID, ok := ring.Verify(ekm, computeAuthHMAC(active[i].PSK[:], ekm)); ok || gotID != "" {
			t.Fatalf("overflow slot %d accepted: (%q,%v)", i, gotID, ok)
		}
	}
	// Zero PSK, duplicate override PSK, wrong MAC, and short MAC fail cleanly.
	for _, bad := range [][]byte{
		computeAuthHMAC(zeroEntry.PSK[:], ekm),
		computeAuthHMAC(dupEntry.PSK[:], ekm),
		make([]byte, 32),
		[]byte("short"),
	} {
		if gotID, ok := ring.Verify(ekm, bad); ok || gotID != "" {
			t.Fatalf("bad MAC accepted: (%q,%v)", gotID, ok)
		}
	}
}

func startHoldServer(t *testing.T) (net.Listener, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen hold: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				// Echo whatever arrives and keep connection open until closed.
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln, func() { _ = ln.Close() }
}

func newTestClient(t *testing.T, env *testEnv, psk [32]byte) *Client {
	t.Helper()
	cli, err := NewClient(ClientConfig{
		Server:          "127.0.0.1",
		ServerPort:      env.port,
		SNI:             env.sni,
		CertSHA256:      env.certPinHex,
		PSKHex:          hex.EncodeToString(psk[:]),
		MinIdleSessions: 0,
		MaxIdleSessions: 2,
		IdleTimeoutSec:  30,
		PaddingMin:      16,
		PaddingMax:      64,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { cli.Close() })
	return cli
}

func TestMultiMemberLiveStatsAndInstantRevocation(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	res, err := GenerateConfig(GenConfigParams{
		OutCert: certPath,
		OutKey:  keyPath,
		SNI:     "node-01.xingzhou.internal",
		Server:  "127.0.0.1",
		Port:    443,
	})
	if err != nil {
		t.Fatalf("GenerateConfig: %v", err)
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("LoadX509KeyPair: %v", err)
	}
	ownerBytes, _ := hex.DecodeString(res.PSKHex)
	var ownerPSK [32]byte
	copy(ownerPSK[:], ownerBytes)

	alicePSK := randomKey(t)
	bobPSK := randomKey(t)
	carolPSK := randomKey(t)
	const aliceID = "m_0000000000a1"
	const bobID = "m_0000000000b2"
	const carolID = "m_0000000000c3"

	srv, err := NewServer(ServerConfig{
		Cert:         cert,
		PSK:          ownerPSK[:],
		Members:      []KeyEntry{{MemberID: aliceID, PSK: alicePSK}, {MemberID: bobID, PSK: bobPSK}},
		MaxSessions:  64,
		IdleTimeout:  30 * time.Second,
		AllowPrivate: true,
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

	pinBytes, _ := hex.DecodeString(res.CertSHA256)
	var pin [32]byte
	copy(pin[:], pinBytes)
	env := &testEnv{
		srv:        srv,
		addr:       ln.Addr().String(),
		port:       ln.Addr().(*net.TCPAddr).AddrPort().Port(),
		sni:        "node-01.xingzhou.internal",
		certPin:    pin,
		certPinHex: res.CertSHA256,
		psk:        ownerPSK[:],
		pskHex:     res.PSKHex,
	}

	holdLn, closeHold := startHoldServer(t)
	defer closeHold()
	holdAP := holdLn.Addr().(*net.TCPAddr).AddrPort()
	udpEcho := startUDPEcho(t)

	ownerCli := newTestClient(t, env, ownerPSK)
	aliceCli := newTestClient(t, env, alicePSK)
	bobCli := newTestClient(t, env, bobPSK)
	carolCli := newTestClient(t, env, carolPSK)

	// Open persistent TCP streams for owner, alice, and bob.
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

	// Exchange TCP payloads for all three.
	sendRecv := func(name string, c net.Conn, size int) {
		t.Helper()
		msg := bytes.Repeat([]byte{byte(name[0])}, size)
		if _, err := c.Write(msg); err != nil {
			t.Fatalf("%s write: %v", name, err)
		}
		got := make([]byte, size)
		if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("%s read mismatch: %v", name, err)
		}
	}
	sendRecv("owner", ownerConn, 1024)
	sendRecv("alice", aliceConn, 2048)
	sendRecv("bob", bobConn, 512)

	// Also exercise UDP accounting for bob.
	pc, err := bobCli.OpenUDP(ctx, Target{Addr: udpEcho.Addr(), Port: udpEcho.Port()})
	if err != nil {
		t.Fatalf("bob OpenUDP: %v", err)
	}
	udpMsg := make([]byte, 300)
	_, _ = rand.Read(udpMsg)
	_ = pc.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := pc.WriteTo(udpMsg, net.UDPAddrFromAddrPort(udpEcho)); err != nil {
		t.Fatalf("bob UDP write: %v", err)
	}
	ubuf := make([]byte, 1024)
	if n, _, err := pc.ReadFrom(ubuf); err != nil || n != len(udpMsg) {
		t.Fatalf("bob UDP read: n=%d err=%v", n, err)
	}
	_ = pc.Close()

	// Verify live per-member stats.
	stats := srv.MemberStats()
	byID := map[string]MemberLiveStats{}
	for _, st := range stats {
		byID[st.MemberID] = st
	}
	if byID[OwnerMemberID].ActiveSessions != 1 || byID[OwnerMemberID].RxBytes != 1024 || byID[OwnerMemberID].TxBytes != 1024 {
		t.Fatalf("unexpected owner stats: %+v", byID[OwnerMemberID])
	}
	if byID[aliceID].ActiveSessions != 1 || byID[aliceID].RxBytes != 2048 || byID[aliceID].TxBytes != 2048 {
		t.Fatalf("unexpected alice stats: %+v", byID[aliceID])
	}
	if byID[bobID].ActiveSessions < 1 || byID[bobID].RxBytes != 512+300 || byID[bobID].TxBytes != 512+300 {
		t.Fatalf("unexpected bob stats: %+v", byID[bobID])
	}
	if byID[aliceID].LastSeenUTC == "" {
		t.Fatalf("missing alice last_seen_utc")
	}

	// Start a blocked reader on alice's live stream, then revoke alice while adding carol.
	aliceReadErr := make(chan error, 1)
	go func() {
		var buf [64]byte
		_, err := aliceConn.Read(buf[:])
		aliceReadErr <- err
	}()
	time.Sleep(15 * time.Millisecond)

	revokeStart := time.Now()
	dropped := srv.UpdateMembers([]KeyEntry{
		{MemberID: bobID, PSK: bobPSK},
		{MemberID: carolID, PSK: carolPSK},
	})
	if dropped != 1 {
		t.Fatalf("dropped=%d want 1", dropped)
	}
	select {
	case err := <-aliceReadErr:
		if err == nil {
			t.Fatal("alice blocked read returned nil after revocation")
		}
		if elapsed := time.Since(revokeStart); elapsed > 100*time.Millisecond {
			t.Fatalf("alice revocation took %v (> 100ms)", elapsed)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("alice live stream did not terminate after revocation")
	}

	// Revoked alice gets nginx decoy on new handshake.
	uc, err := dialRawUTLS(t, env.addr, env.sni, env.certPin)
	if err != nil {
		t.Fatalf("alice raw tls dial: %v", err)
	}
	cs := uc.ConnectionState()
	ekm, err := cs.ExportKeyingMaterial(EKMLabel, nil, 32)
	if err != nil {
		t.Fatal(err)
	}
	req := make([]byte, 4+32+2+32)
	copy(req[0:4], AuthMagic[:])
	copy(req[4:36], computeAuthHMAC(alicePSK[:], ekm))
	binary.BigEndian.PutUint16(req[36:38], 32)
	_, _ = rand.Read(req[38:])
	_, _ = uc.Write(req)
	_ = uc.SetReadDeadline(time.Now().Add(2 * time.Second))
	decoy, _ := io.ReadAll(uc)
	_ = uc.Close()
	if !strings.Contains(string(decoy), "Welcome to nginx!") {
		t.Fatalf("revoked alice did not receive decoy: %q", string(decoy))
	}

	// Owner and bob live streams MUST remain completely uninterrupted!
	sendRecv("owner", ownerConn, 256)
	sendRecv("bob", bobConn, 256)

	// Dynamically added carol authenticates immediately with zero restart!
	carolConn, err := carolCli.DialTCP(ctx, Target{Addr: holdAP.Addr(), Port: holdAP.Port()})
	if err != nil {
		t.Fatalf("carol DialTCP after hot-add failed: %v", err)
	}
	sendRecv("carol", carolConn, 128)
	_ = carolConn.Close()

	// Concurrent stress on UpdateMembers + Verify + MemberStats.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if idx%2 == 0 {
					srv.UpdateMembers([]KeyEntry{
						{MemberID: bobID, PSK: bobPSK},
						{MemberID: carolID, PSK: carolPSK},
					})
				} else {
					_ = srv.MemberStats()
					_, _ = srv.keyRing.Load().Verify(ekm, computeAuthHMAC(ownerPSK[:], ekm))
				}
			}
		}(i)
	}
	wg.Wait()
}

func TestBuildMemberClientJSON(t *testing.T) {
	psk := randomKey(t)
	pskHex := strings.ToUpper(hex.EncodeToString(psk[:]))
	pin := strings.ToLower(strings.Repeat("ab", 32))

	raw, err := BuildMemberClientJSON("198.51.100.10", 443, "Edge.Example.COM", pin, "m_0123456789ab", "Alice Laptop", pskHex)
	if err != nil {
		t.Fatalf("BuildMemberClientJSON: %v", err)
	}
	var doc ClientNodesFile
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if doc.Schema != "xingzhou-contract/v1" || doc.ActiveNode != "m_0123456789ab" || len(doc.Nodes) != 1 {
		t.Fatalf("unexpected doc: %+v", doc)
	}
	n := doc.Nodes[0]
	if n.ID != "m_0123456789ab" || n.Label != "Alice Laptop" || n.Server != "198.51.100.10" || n.Port != 443 ||
		n.SNI != "edge.example.com" || n.CertSHA256 != strings.ToUpper(pin) || n.PSKHex != strings.ToLower(pskHex) ||
		n.MinIdle != 3 || n.MaxIdle != 8 || n.IdleTimeoutSec != 90 || n.PaddingMin != 16 || n.PaddingMax != 256 ||
		n.MinServerRev != ServerRev {
		t.Fatalf("unexpected node: %+v", n)
	}
	// Deterministic output check.
	raw2, err := BuildMemberClientJSON("198.51.100.10", 443, "Edge.Example.COM", pin, "m_0123456789ab", "Alice Laptop", pskHex)
	if err != nil || !bytes.Equal(raw, raw2) {
		t.Fatal("BuildMemberClientJSON not deterministic")
	}
	// Reject invalid inputs.
	for _, tc := range []struct {
		host   string
		port   int
		sni    string
		pin    string
		id     string
		label  string
		pskHex string
	}{
		{"", 443, "a.b", pin, "m_1", "x", pskHex},
		{"198.51.100.10", 0, "a.b", pin, "m_1", "x", pskHex},
		{"198.51.100.10", 443, "a.b", pin, "m_1", "x", "bad"},
		{"198.51.100.10", 443, "a.b", pin, "m_1", "x", strings.Repeat("00", 32)},
	} {
		if _, err := BuildMemberClientJSON(tc.host, tc.port, tc.sni, tc.pin, tc.id, tc.label, tc.pskHex); err == nil {
			t.Fatalf("accepted invalid args: %+v", tc)
		}
	}
}
