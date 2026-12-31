package tdtls

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/metacubex/utls"
)

const (
	DefaultMaxSessions = 256
	DefaultIdleTimeout = 180 * time.Second
	tcpDialTimeout     = 10 * time.Second
	udpIdleTimeout     = 60 * time.Second
	handshakeTimeout   = 10 * time.Second
)

type ServerConfig struct {
	Cert               tls.Certificate
	PSK                []byte
	Members            []KeyEntry
	MaxSessions        int
	IdleTimeout        time.Duration
	WanDev             string
	AllowPrivate       bool
	ServerPort         uint16
	ServerSNI          string
	ServerCertSHA256   string
	ServerVersion      string
	RealityPrivateKey  []byte
	RealityPublicKey   string
	RealityShortID     string
	RealityDest        string
	RealityServerNames []string
	RealityDialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	DialContext        func(ctx context.Context, network, addr string) (net.Conn, error)
	ListenPacket       func(ctx context.Context, network, addr string) (net.PacketConn, error)
}

type Server struct {
	cfg              ServerConfig
	tlsCfg           *tls.Config
	realityCfg       *utls.RealityConfig
	realityPubKey    string
	realityShortID   string
	ownerPSK         [32]byte
	keyRing          atomic.Pointer[KeyRing]
	subKeyRing       atomic.Pointer[SubKeyRing]
	serverPort       uint16
	serverSNI        string
	serverCertSHA256 string
	serverVersion    string
	membersMu        sync.Mutex
	memberStats      map[string]*memberCounter
	memberConns      map[string]map[*activeMemberConn]struct{}
	sem              chan struct{}
	telem            *telemCollector
	startedAt        time.Time
	activeSessions   atomic.Int64
	totalSessions    atomic.Uint64
	totalStreams     atomic.Uint64
	wg               sync.WaitGroup
}

func NewServer(cfg ServerConfig) (*Server, error) {
	if len(cfg.PSK) != 32 {
		return nil, errors.New("psk must be 32 bytes")
	}
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = DefaultMaxSessions
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = DefaultIdleTimeout
	}
	serverVersion := strings.TrimSpace(cfg.ServerVersion)
	if serverVersion == "" {
		serverVersion = "0.8.0"
	}
	var ownerPSK [32]byte
	copy(ownerPSK[:], cfg.PSK)
	ring := newKeyRing(ownerPSK, cfg.Members)
	subRing := newSubKeyRing(cfg.Members)
	stats := make(map[string]*memberCounter, len(ring.entries))
	for i := range ring.entries {
		stats[ring.entries[i].MemberID] = &memberCounter{}
	}

	var (
		tlsCfg           *tls.Config
		realityCfg       *utls.RealityConfig
		realityPubKey    string
		realityShortID   string
		serverCertSHA256 string
		serverSNI        = strings.ToLower(strings.TrimSpace(cfg.ServerSNI))
	)

	if len(cfg.RealityPrivateKey) > 0 {
		if len(cfg.RealityPrivateKey) != 32 || isAllZeroBytes(cfg.RealityPrivateKey) {
			return nil, errors.New("reality private key must be 32 non-zero bytes")
		}
		privECDH, err := ecdh.X25519().NewPrivateKey(cfg.RealityPrivateKey)
		if err != nil {
			return nil, errors.New("invalid reality x25519 private key")
		}
		derivedPub := base64.RawURLEncoding.EncodeToString(privECDH.PublicKey().Bytes())
		if pub := strings.TrimSpace(cfg.RealityPublicKey); pub != "" {
			if _, err := ParseRealityKey(pub); err != nil || pub != derivedPub {
				return nil, errors.New("reality public key mismatch")
			}
		}
		realityPubKey = derivedPub

		sidBytes, err := ParseRealityShortID(cfg.RealityShortID)
		if err != nil {
			return nil, errors.New("invalid reality short_id")
		}
		realityShortID = strings.ToLower(strings.TrimSpace(cfg.RealityShortID))

		dest := strings.TrimSpace(cfg.RealityDest)
		if dest == "" {
			return nil, errors.New("reality dest is required")
		}
		if _, _, err := net.SplitHostPort(dest); err != nil {
			return nil, errors.New("reality dest must be host:port")
		}

		serverNames := make(map[string]bool)
		for _, sn := range cfg.RealityServerNames {
			clean := strings.ToLower(strings.TrimSpace(sn))
			if clean != "" {
				serverNames[clean] = true
				if serverSNI == "" {
					serverSNI = clean
				}
			}
		}
		if serverSNI != "" {
			serverNames[serverSNI] = true
		}
		if len(serverNames) == 0 {
			return nil, errors.New("reality server_names is required")
		}

		dialFn := cfg.RealityDialContext
		if dialFn == nil {
			dialFn = (&net.Dialer{Timeout: 8 * time.Second}).DialContext
		}
		privCopy := make([]byte, 32)
		copy(privCopy, cfg.RealityPrivateKey)

		realityCfg = &utls.RealityConfig{
			DialContext: dialFn,
			Type:        "tcp",
			Dest:        dest,
			ServerNames: serverNames,
			PrivateKey:  privCopy,
			ShortIds:    map[[8]byte]bool{sidBytes: true},
			MaxTimeDiff: 120 * time.Second,
			LimitFallbackUpload: utls.RealityLimitFallback{
				AfterBytes:       65536,
				BytesPerSec:      131072,
				BurstBytesPerSec: 262144,
			},
			LimitFallbackDownload: utls.RealityLimitFallback{
				AfterBytes:       65536,
				BytesPerSec:      131072,
				BurstBytesPerSec: 262144,
			},
			Config: utls.Config{
				SessionTicketsDisabled: true,
				MinVersion:             utls.VersionTLS13,
			},
		}
	} else {
		serverCertSHA256 = strings.ToUpper(strings.TrimSpace(cfg.ServerCertSHA256))
		if serverCertSHA256 == "" && len(cfg.Cert.Certificate) > 0 {
			sum := sha256.Sum256(cfg.Cert.Certificate[0])
			serverCertSHA256 = strings.ToUpper(hex.EncodeToString(sum[:]))
		}
		if serverSNI == "" {
			if cfg.Cert.Leaf != nil && len(cfg.Cert.Leaf.DNSNames) > 0 {
				serverSNI = strings.ToLower(strings.TrimSpace(cfg.Cert.Leaf.DNSNames[0]))
			} else if len(cfg.Cert.Certificate) > 0 {
				if leaf, err := x509.ParseCertificate(cfg.Cert.Certificate[0]); err == nil && len(leaf.DNSNames) > 0 {
					serverSNI = strings.ToLower(strings.TrimSpace(leaf.DNSNames[0]))
				}
			}
		}
		tlsCfg = &tls.Config{
			MinVersion:   tls.VersionTLS13,
			NextProtos:   []string{"h2", "http/1.1"},
			Certificates: []tls.Certificate{cfg.Cert},
		}
	}

	srv := &Server{
		cfg:              cfg,
		tlsCfg:           tlsCfg,
		realityCfg:       realityCfg,
		realityPubKey:    realityPubKey,
		realityShortID:   realityShortID,
		ownerPSK:         ownerPSK,
		serverPort:       cfg.ServerPort,
		serverSNI:        serverSNI,
		serverCertSHA256: serverCertSHA256,
		serverVersion:    serverVersion,
		memberStats:      stats,
		memberConns:      make(map[string]map[*activeMemberConn]struct{}),
		sem:              make(chan struct{}, cfg.MaxSessions),
		telem:            newTelemCollector(cfg.WanDev),
		startedAt:        time.Now(),
	}
	srv.keyRing.Store(ring)
	srv.subKeyRing.Store(subRing)
	return srv, nil
}

func (s *Server) ActiveSessions() int64 { return s.activeSessions.Load() }
func (s *Server) TotalSessions() uint64 { return s.totalSessions.Load() }
func (s *Server) TotalStreams() uint64  { return s.totalStreams.Load() }

func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		rawConn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				s.wg.Wait()
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			s.wg.Wait()
			return err
		}
		select {
		case s.sem <- struct{}{}:
		default:
			_ = rawConn.Close()
			continue
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer func() { <-s.sem }()
			s.handleConn(ctx, c)
		}(rawConn)
	}
}

func (s *Server) handleConn(ctx context.Context, rawConn net.Conn) {
	defer rawConn.Close()

	tcpConn, _ := rawConn.(*net.TCPConn)
	if tcpConn != nil {
		_ = tcpConn.SetNoDelay(true)
		_ = tcpConn.SetKeepAlive(true)
		_ = tcpConn.SetKeepAlivePeriod(30 * time.Second)
	}

	isReality := s.realityCfg != nil
	var sessConn tlsSessionConn
	if isReality {
		stopClose := context.AfterFunc(ctx, func() { _ = rawConn.Close() })
		_ = rawConn.SetDeadline(time.Now().Add(20 * time.Second))
		hsCtx, hsCancel := context.WithTimeout(ctx, handshakeTimeout)
		rConn, err := utls.RealityServer(hsCtx, rawConn, s.realityCfg)
		hsCancel()
		stopClose()
		if err != nil {
			// Unauthenticated probers were already transparently relayed to
			// RealityDest and closed by utls.RealityServer.
			return
		}
		_ = rConn.SetDeadline(time.Time{})
		sessConn = utlsSessionConn{Conn: rConn}
		defer rConn.Close()
	} else {
		tlsConn := tls.Server(rawConn, s.tlsCfg)
		defer tlsConn.Close()

		hsCtx, hsCancel := context.WithTimeout(ctx, handshakeTimeout)
		err := tlsConn.HandshakeContext(hsCtx)
		hsCancel()
		if err != nil {
			return
		}
		if tlsConn.ConnectionState().Version != tls.VersionTLS13 {
			serveDecoyHTTPS(tlsConn)
			return
		}
		sessConn = stdTLSConn{Conn: tlsConn}
	}

	ekm, err := sessConn.ExportKeyingMaterial(EKMLabel, nil, 32)
	if err != nil {
		return
	}

	rejectAuth := func() {
		if !isReality {
			serveDecoyHTTPS(sessConn)
		}
	}

	// Read and verify TD-TLS-1 auth header; legacy mode serves an nginx decoy on
	// mismatch while REALITY mode closes cleanly (unauthenticated probers were
	// already forwarded to the real target website before reaching this point).
	_ = sessConn.SetReadDeadline(time.Now().Add(handshakeTimeout))
	var magic [4]byte
	if _, err := io.ReadFull(sessConn, magic[:]); err != nil {
		return
	}
	if magic == AuthSubMagic {
		s.handleSubAuth(sessConn, ekm, isReality)
		return
	}
	if magic != AuthMagic {
		rejectAuth()
		return
	}
	var authMeta [34]byte
	if _, err := io.ReadFull(sessConn, authMeta[:]); err != nil {
		rejectAuth()
		return
	}
	gotMAC := authMeta[:32]
	padLen := int(binary.BigEndian.Uint16(authMeta[32:34]))
	if padLen < AuthPadMin || padLen > AuthPadMax {
		rejectAuth()
		return
	}
	var padBuf [AuthPadMax]byte
	if _, err := io.ReadFull(sessConn, padBuf[:padLen]); err != nil {
		rejectAuth()
		return
	}
	memberID, ok := s.keyRing.Load().Verify(ekm, gotMAC)
	if !ok {
		rejectAuth()
		return
	}

	sessCtx, sessCancel := context.WithCancel(ctx)
	defer sessCancel()
	ac, counter := s.registerMemberConn(memberID, rawConn, sessCancel)
	if ac == nil {
		return
	}
	defer s.unregisterMemberConn(ac, counter)

	// Send auth success response with random padding in a single write.
	respPad := randomPadLen(RespPadMin, RespPadMax)
	resp := make([]byte, 4+2+respPad)
	copy(resp[0:4], AuthOKMagic[:])
	binary.BigEndian.PutUint16(resp[4:6], uint16(respPad))
	_, _ = rand.Read(resp[6:])
	_ = sessConn.SetWriteDeadline(time.Now().Add(handshakeTimeout))
	if _, err := sessConn.Write(resp); err != nil {
		return
	}
	_ = sessConn.SetDeadline(time.Time{})

	s.activeSessions.Add(1)
	s.totalSessions.Add(1)
	defer s.activeSessions.Add(-1)

	s.sessionLoop(sessCtx, sessConn, tcpConn, counter)
}

// handleSubAuth serves the authenticated TD-TLS-1 subscription payload and
// closes the connection immediately. It never enters sessionLoop or allows any
// TCP/UDP relay.
func (s *Server) handleSubAuth(tlsConn tlsSessionConn, ekm []byte, isReality bool) {
	rejectSub := func() {
		if !isReality {
			serveDecoyHTTPS(tlsConn)
		}
	}
	var authMeta [34]byte
	if _, err := io.ReadFull(tlsConn, authMeta[:]); err != nil {
		rejectSub()
		return
	}
	gotMAC := authMeta[:32]
	padLen := int(binary.BigEndian.Uint16(authMeta[32:34]))
	if padLen < AuthPadMin || padLen > AuthPadMax {
		rejectSub()
		return
	}
	var padBuf [AuthPadMax]byte
	if _, err := io.ReadFull(tlsConn, padBuf[:padLen]); err != nil {
		rejectSub()
		return
	}
	entry, ok := s.subKeyRing.Load().VerifySub(ekm, gotMAC)
	if !ok {
		rejectSub()
		return
	}
	pskHex := hex.EncodeToString(entry.PSK[:])
	clear(entry.PSK[:])
	clear(entry.SubToken[:])

	node := SubscriptionNode{
		ID:             "node-" + entry.MemberID,
		Name:           entry.Label,
		Protocol:       "tls",
		Host:           "",
		Port:           int(s.serverPort),
		SNI:            s.serverSNI,
		PSKHex:         pskHex,
		MinIdle:        3,
		MaxIdle:        8,
		IdleTimeoutSec: 90,
		PaddingMin:     16,
		PaddingMax:     256,
		MinServerRev:   "1.8.0-M1",
	}
	if isReality {
		node.RealityPublicKey = s.realityPubKey
		node.RealityShortID = s.realityShortID
	} else {
		node.CertSHA256 = s.serverCertSHA256
	}

	payload := SubscriptionPayload{
		Schema:        SubSchema,
		ServerVersion: s.serverVersion,
		MemberID:      entry.MemberID,
		MemberLabel:   entry.Label,
		UpdatedUTC:    time.Now().UTC().Format(time.RFC3339),
		Nodes:         []SubscriptionNode{node},
	}
	jsonBytes, err := json.Marshal(payload)
	payload.Nodes[0].PSKHex = ""
	pskHex = ""
	if err != nil || len(jsonBytes) == 0 || len(jsonBytes) > MaxSubPayloadBytes {
		clear(jsonBytes)
		rejectSub()
		return
	}
	defer clear(jsonBytes)

	respPad := randomPadLen(RespPadMin, RespPadMax)
	resp := make([]byte, 4+2+respPad+4+len(jsonBytes))
	defer clear(resp)
	copy(resp[0:4], AuthSubOKMagic[:])
	binary.BigEndian.PutUint16(resp[4:6], uint16(respPad))
	_, _ = rand.Read(resp[6 : 6+respPad])
	binary.BigEndian.PutUint32(resp[6+respPad:10+respPad], uint32(len(jsonBytes)))
	copy(resp[10+respPad:], jsonBytes)

	_ = tlsConn.SetWriteDeadline(time.Now().Add(handshakeTimeout))
	_, _ = tlsConn.Write(resp)
}

func (s *Server) sessionLoop(ctx context.Context, tlsConn tlsSessionConn, tcpConn *net.TCPConn, counter *memberCounter) {
	var cmdHdr [3]byte
	var padDiscard [CmdPadMax]byte

	for {
		if ctx.Err() != nil {
			return
		}
		_ = tlsConn.SetReadDeadline(time.Now().Add(s.cfg.IdleTimeout))
		if _, err := io.ReadFull(tlsConn, cmdHdr[:]); err != nil {
			return
		}
		cmd := cmdHdr[0]
		padLen := int(binary.BigEndian.Uint16(cmdHdr[1:3]))
		if padLen > CmdPadMax {
			return
		}
		if padLen > 0 {
			if _, err := io.ReadFull(tlsConn, padDiscard[:padLen]); err != nil {
				return
			}
		}
		_ = tlsConn.SetReadDeadline(time.Time{})

		switch cmd {
		case CmdTCP:
			if !s.handleTCP(ctx, tlsConn, counter) {
				return
			}
		case CmdUDP:
			if !s.handleUDP(ctx, tlsConn, counter) {
				return
			}
		case CmdPing:
			counter.touchNow()
			_ = tlsConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_, err := tlsConn.Write([]byte{StatusOK})
			_ = tlsConn.SetWriteDeadline(time.Time{})
			if err != nil {
				return
			}
		case CmdTelem:
			telem := s.collectTelemetry(tcpConn)
			payload, err := json.Marshal(telem)
			if err != nil || len(payload) > 65535 {
				return
			}
			msg := make([]byte, 2+len(payload))
			binary.BigEndian.PutUint16(msg[0:2], uint16(len(payload)))
			copy(msg[2:], payload)
			_ = tlsConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_, err = tlsConn.Write(msg)
			_ = tlsConn.SetWriteDeadline(time.Time{})
			if err != nil {
				return
			}
		case CmdClose:
			return
		default:
			return
		}
	}
}

func (s *Server) dialTargetTCP(ctx context.Context, host string, port uint16, ip netip.Addr) (net.Conn, error) {
	if port == 0 {
		return nil, ErrProtocol
	}
	if !s.cfg.AllowPrivate {
		if ip.IsValid() {
			if isDisallowedIP(ip) {
				return nil, errors.New("disallowed target IP")
			}
		} else {
			if isDisallowedHost(host) {
				return nil, errors.New("disallowed target host")
			}
		}
	}

	dialCtx, cancel := context.WithTimeout(ctx, tcpDialTimeout)
	defer cancel()
	addr := net.JoinHostPort(host, strconv.Itoa(int(port)))

	if s.cfg.DialContext != nil {
		return s.cfg.DialContext(dialCtx, "tcp", addr)
	}

	if !s.cfg.AllowPrivate && !ip.IsValid() {
		// Resolve first so private/loopback DNS rebinding targets are rejected.
		ips, err := net.DefaultResolver.LookupNetIP(dialCtx, "ip", host)
		if err != nil || len(ips) == 0 {
			return nil, errors.New("dns lookup failed")
		}
		var chosen netip.Addr
		for _, candidate := range ips {
			c := candidate.Unmap()
			if !isDisallowedIP(c) {
				chosen = c
				break
			}
		}
		if !chosen.IsValid() {
			return nil, errors.New("disallowed resolved target")
		}
		addr = net.JoinHostPort(chosen.String(), strconv.Itoa(int(port)))
	}

	d := net.Dialer{Timeout: tcpDialTimeout, KeepAlive: 30 * time.Second}
	c, err := d.DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	return c, nil
}

func closeWriteConn(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}

func (s *Server) handleTCP(ctx context.Context, tlsConn tlsSessionConn, counter *memberCounter) bool {
	_ = tlsConn.SetReadDeadline(time.Now().Add(handshakeTimeout))
	host, port, ip, err := readTargetAddr(tlsConn)
	_ = tlsConn.SetReadDeadline(time.Time{})
	if err != nil {
		return false
	}

	target, err := s.dialTargetTCP(ctx, host, port, ip)
	if err != nil {
		_ = tlsConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_, werr := tlsConn.Write([]byte{StatusErr})
		_ = tlsConn.SetWriteDeadline(time.Time{})
		return werr == nil
	}
	stopCancel := context.AfterFunc(ctx, func() { _ = target.Close() })
	defer stopCancel()
	defer target.Close()

	_ = tlsConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err = tlsConn.Write([]byte{StatusOK})
	_ = tlsConn.SetWriteDeadline(time.Time{})
	if err != nil {
		return false
	}
	s.totalStreams.Add(1)

	var writeMu sync.Mutex
	var clientFin atomic.Bool
	var t2cClean atomic.Bool
	t2cDone := make(chan struct{})

	// Target -> Client frame writer with symmetric AnyTLS coalesced padding/fragmenting.
	go func() {
		defer close(t2cDone)
		buf := make([]byte, MaxFramePayload)
		srvWriteCount := 0
		for {
			n, rerr := target.Read(buf)
			if n > 0 {
				writeMu.Lock()
				werr := writeObfuscatedData(tlsConn, srvWriteCount, buf[:n], 32, 360)
				writeMu.Unlock()
				srvWriteCount++
				if werr != nil {
					_ = target.Close()
					return
				}
				counter.addTx(uint64(n))
			}
			if rerr != nil {
				if errors.Is(rerr, io.EOF) {
					writeMu.Lock()
					werr := writeFrame(tlsConn, FrameFin, nil)
					writeMu.Unlock()
					if werr == nil {
						t2cClean.Store(true)
						if !clientFin.Load() {
							// Bound wait for client's symmetric FRAME_FIN.
							_ = tlsConn.SetReadDeadline(time.Now().Add(30 * time.Second))
						}
					}
					return
				}
				writeMu.Lock()
				_ = writeFrame(tlsConn, FrameRst, nil)
				writeMu.Unlock()
				_ = target.Close()
				return
			}
		}
	}()

	// Client -> Target frame reader.
	c2tClean := false
	readBuf := make([]byte, MaxFramePayload)
	for {
		ftype, n, rerr := readFrame(tlsConn, readBuf)
		if rerr != nil {
			_ = target.Close()
			break
		}
		switch ftype {
		case FrameData:
			if n > 0 {
				if _, werr := target.Write(readBuf[:n]); werr != nil {
					_ = target.Close()
					goto doneC2T
				}
				counter.addRx(uint64(n))
			}
		case FramePad:
			// Ignore random padding frames.
		case FrameFin:
			clientFin.Store(true)
			closeWriteConn(target)
			c2tClean = true
			goto doneC2T
		case FrameRst:
			_ = target.Close()
			goto doneC2T
		default:
			_ = target.Close()
			goto doneC2T
		}
	}

doneC2T:
	if !c2tClean {
		_ = target.Close()
	}
	<-t2cDone
	_ = tlsConn.SetReadDeadline(time.Time{})
	return c2tClean && t2cClean.Load()
}

func (s *Server) openUDPSocket(ctx context.Context) (net.PacketConn, error) {
	if s.cfg.ListenPacket != nil {
		return s.cfg.ListenPacket(ctx, "udp", ":0")
	}
	var lc net.ListenConfig
	return lc.ListenPacket(ctx, "udp", ":0")
}

func (s *Server) resolveUDPTarget(ctx context.Context, host string, port uint16, ip netip.Addr) (*net.UDPAddr, error) {
	if port == 0 {
		return nil, ErrProtocol
	}
	if ip.IsValid() {
		ip = ip.Unmap()
		if !s.cfg.AllowPrivate && isDisallowedIP(ip) {
			return nil, errors.New("disallowed target IP")
		}
		return net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, port)), nil
	}
	if !s.cfg.AllowPrivate && isDisallowedHost(host) {
		return nil, errors.New("disallowed target host")
	}
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(rctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return nil, errors.New("dns lookup failed")
	}
	for _, cand := range ips {
		c := cand.Unmap()
		if s.cfg.AllowPrivate || !isDisallowedIP(c) {
			return net.UDPAddrFromAddrPort(netip.AddrPortFrom(c, port)), nil
		}
	}
	return nil, errors.New("disallowed resolved target")
}

func (s *Server) handleUDP(ctx context.Context, tlsConn tlsSessionConn, counter *memberCounter) bool {
	pc, err := s.openUDPSocket(ctx)
	if err != nil {
		_ = writeFrame(tlsConn, FrameRst, nil)
		return false
	}
	stopCancel := context.AfterFunc(ctx, func() { _ = pc.Close() })
	defer stopCancel()
	defer pc.Close()
	s.totalStreams.Add(1)

	var writeMu sync.Mutex
	var clientFin atomic.Bool
	var u2cClean atomic.Bool
	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())

	stopWatch := make(chan struct{})
	defer close(stopWatch)

	// 60s idle watchdog closes pc cleanly when no datagrams flow in either direction.
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stopWatch:
				return
			case <-ctx.Done():
				_ = pc.Close()
				return
			case now := <-ticker.C:
				if now.UnixNano()-lastActive.Load() >= int64(udpIdleTimeout) {
					_ = pc.Close()
					return
				}
			}
		}
	}()

	u2cDone := make(chan struct{})
	go func() {
		defer close(u2cDone)
		buf := make([]byte, MaxFramePayload)
		for {
			n, from, rerr := pc.ReadFrom(buf)
			if n > 0 {
				lastActive.Store(time.Now().UnixNano())
				if ua, ok := from.(*net.UDPAddr); ok {
					if ap, ok2 := netip.AddrFromSlice(ua.IP); ok2 {
						encoded, encErr := encodeUDPDatagram(netip.AddrPortFrom(ap.Unmap(), uint16(ua.Port)), buf[:n])
						if encErr == nil {
							writeMu.Lock()
							werr := writeFrame(tlsConn, FrameData, encoded)
							writeMu.Unlock()
							if werr != nil {
								_ = pc.Close()
								return
							}
							counter.addTx(uint64(n))
						}
					}
				}
			}
			if rerr != nil {
				writeMu.Lock()
				werr := writeFrame(tlsConn, FrameFin, nil)
				writeMu.Unlock()
				if werr == nil {
					u2cClean.Store(true)
					if !clientFin.Load() {
						_ = tlsConn.SetReadDeadline(time.Now().Add(15 * time.Second))
					}
				}
				return
			}
		}
	}()

	c2uClean := false
	readBuf := make([]byte, MaxFramePayload)
	for {
		_ = tlsConn.SetReadDeadline(time.Now().Add(udpIdleTimeout + 5*time.Second))
		ftype, n, rerr := readFrame(tlsConn, readBuf)
		if rerr != nil {
			_ = pc.Close()
			break
		}
		switch ftype {
		case FrameData:
			lastActive.Store(time.Now().UnixNano())
			host, port, ip, payload, derr := decodeUDPDatagram(readBuf[:n])
			if derr != nil {
				continue
			}
			targetAddr, rerr := s.resolveUDPTarget(ctx, host, port, ip)
			if rerr != nil {
				continue
			}
			if wn, werr := pc.WriteTo(payload, targetAddr); werr == nil && wn > 0 {
				counter.addRx(uint64(wn))
			}
		case FramePad:
			// Ignore padding frame.
		case FrameFin:
			clientFin.Store(true)
			c2uClean = true
			_ = pc.Close()
			goto doneUDP
		case FrameRst:
			_ = pc.Close()
			goto doneUDP
		default:
			_ = pc.Close()
			goto doneUDP
		}
	}

doneUDP:
	<-u2cDone
	_ = tlsConn.SetReadDeadline(time.Time{})
	return c2uClean && u2cClean.Load()
}
