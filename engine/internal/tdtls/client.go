package tdtls

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/metacubex/utls"
)

const telemCacheTTL = 3 * time.Second

// Target identifies a TCP or UDP destination routed over TD-TLS-1.
type Target struct {
	Addr netip.Addr
	Host string
	Port uint16
}

func (t Target) TCPAddr() *net.TCPAddr {
	if t.Addr.IsValid() {
		return net.TCPAddrFromAddrPort(netip.AddrPortFrom(t.Addr.Unmap(), t.Port))
	}
	return &net.TCPAddr{Port: int(t.Port)}
}

func (t Target) UDPAddr() *net.UDPAddr {
	if t.Addr.IsValid() {
		return net.UDPAddrFromAddrPort(netip.AddrPortFrom(t.Addr.Unmap(), t.Port))
	}
	return &net.UDPAddr{Port: int(t.Port)}
}

type ClientConfig struct {
	Server           string
	ServerPort       uint16
	SNI              string
	CertSHA256       string
	RealityPublicKey string
	RealityShortID   string
	PSKHex           string
	MinIdleSessions  int
	MaxIdleSessions  int
	IdleTimeoutSec   int
	PaddingMin       int
	PaddingMax       int
	DialTCP          func(ctx context.Context, addr string) (net.Conn, error)
}

type ClientStats struct {
	Configured    bool
	Ready         bool
	ServerRev     string
	Port          int
	ActiveStreams int64
	IdleSessions  int
	PoolHits      uint64
	PoolOpens     uint64
	LastRttMs     float64
	ServerTelemOK bool
	SrvCC         string
	SrvRttMs      float64
	SrvMinRttMs   float64
	SrvCwnd       uint32
	SrvRetransPct float64
	SrvCpuBusy    float64
	SrvCpuSteal   float64
	SrvFqDropped  uint64
	SrvRmemMax    int64
	SrvWmemMax    int64
}

type session struct {
	conn     *utls.UConn
	lastUsed time.Time
}

func (s *session) closeGraceful() {
	if s == nil || s.conn == nil {
		return
	}
	_ = s.conn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
	_, _ = s.conn.Write([]byte{CmdClose, 0, 0})
	_ = s.conn.Close()
}

type Client struct {
	mu     sync.Mutex
	closed bool

	server         string
	serverPort     uint16
	sni            string
	certPin        [32]byte
	realityMode    bool
	realityPub     []byte
	realityShortID [8]byte
	psk            []byte
	minIdle     int
	maxIdle     int
	idleTimeout time.Duration
	padMin      int
	padMax      int
	dialTCP     func(ctx context.Context, addr string) (net.Conn, error)

	poolMu sync.Mutex
	idle   []*session

	activeStreams atomic.Int64
	poolHits      atomic.Uint64
	poolOpens     atomic.Uint64
	lastRttMicros atomic.Int64

	telemMu       sync.RWMutex
	srvTelem      ServerTelemetry
	srvTelemOK    bool
	srvTelemAt    time.Time
	telemFetching atomic.Bool

	ctx       context.Context
	cancel    context.CancelFunc
	warmWake  chan struct{}
	wg        sync.WaitGroup
	startOnce sync.Once
	closeOnce sync.Once
}

func NewClient(opts ClientConfig) (*Client, error) {
	server := strings.TrimSpace(opts.Server)
	if server == "" || opts.ServerPort == 0 {
		return nil, ErrProtocol
	}
	var (
		pinBytes       []byte
		realityMode    bool
		realityPub     []byte
		realityShortID [8]byte
		err            error
	)
	if strings.TrimSpace(opts.RealityPublicKey) != "" {
		realityPub, err = ParseRealityKey(opts.RealityPublicKey)
		if err != nil {
			return nil, ErrProtocol
		}
		realityShortID, err = ParseRealityShortID(opts.RealityShortID)
		if err != nil {
			return nil, ErrProtocol
		}
		realityMode = true
	} else {
		pinBytes, err = hex.DecodeString(strings.TrimSpace(opts.CertSHA256))
		if err != nil || len(pinBytes) != 32 {
			return nil, ErrProtocol
		}
	}
	pskBytes, err := hex.DecodeString(strings.TrimSpace(opts.PSKHex))
	if err != nil || len(pskBytes) != 32 || bytes.Equal(pskBytes, make([]byte, 32)) {
		return nil, ErrProtocol
	}

	minIdle := opts.MinIdleSessions
	if minIdle < 0 {
		minIdle = 0
	}
	if minIdle > 16 {
		minIdle = 16
	}
	maxIdle := opts.MaxIdleSessions
	if maxIdle <= 0 {
		maxIdle = 8
	}
	if maxIdle < minIdle {
		maxIdle = minIdle
	}
	if maxIdle > 32 {
		maxIdle = 32
	}
	idleSec := opts.IdleTimeoutSec
	if idleSec <= 0 {
		idleSec = 90
	}
	if idleSec < 15 {
		idleSec = 15
	}
	if idleSec > 600 {
		idleSec = 600
	}
	padMin := opts.PaddingMin
	if padMin < 0 {
		padMin = 0
	}
	if padMin > 1024 {
		padMin = 1024
	}
	padMax := opts.PaddingMax
	if padMax < padMin {
		padMax = padMin
	}
	if padMax > 1024 {
		padMax = 1024
	}
	sni := strings.TrimSpace(opts.SNI)
	if sni == "" {
		sni = server
	}

	ctx, cancel := context.WithCancel(context.Background())
	c := &Client{
		server:         server,
		serverPort:     opts.ServerPort,
		sni:            sni,
		realityMode:    realityMode,
		realityPub:     realityPub,
		realityShortID: realityShortID,
		psk:            pskBytes,
		minIdle:        minIdle,
		maxIdle:        maxIdle,
		idleTimeout:    time.Duration(idleSec) * time.Second,
		padMin:         padMin,
		padMax:         padMax,
		dialTCP:        opts.DialTCP,
		ctx:            ctx,
		cancel:         cancel,
		warmWake:       make(chan struct{}, 1),
	}
	if !realityMode {
		copy(c.certPin[:], pinBytes)
	}
	return c, nil
}

func (c *Client) StartWarmer() {
	c.startOnce.Do(func() {
		c.wg.Add(1)
		go c.warmerLoop()
	})
}

func (c *Client) triggerWarm() {
	select {
	case c.warmWake <- struct{}{}:
	default:
	}
}

func (c *Client) ResetPool() {
	c.drainIdle()
	c.triggerWarm()
}

func (c *Client) Close() error {
	c.mu.Lock()
	c.closed = true
	cancel := c.cancel
	c.mu.Unlock()

	c.closeOnce.Do(func() {
		if cancel != nil {
			cancel()
		}
		c.wg.Wait()
		c.drainIdle()
	})
	return nil
}

func (c *Client) drainIdle() {
	c.poolMu.Lock()
	sessions := c.idle
	c.idle = nil
	c.poolMu.Unlock()
	for _, s := range sessions {
		s.closeGraceful()
	}
}

func (c *Client) IdleCount() int {
	c.poolMu.Lock()
	n := len(c.idle)
	c.poolMu.Unlock()
	return n
}

func (c *Client) ActiveStreams() int64 { return c.activeStreams.Load() }
func (c *Client) PoolHits() uint64     { return c.poolHits.Load() }
func (c *Client) PoolOpens() uint64    { return c.poolOpens.Load() }

func (c *Client) isAvailable() bool {
	c.mu.Lock()
	ok := !c.closed
	c.mu.Unlock()
	return ok
}

func (c *Client) dialUnderlyingTCP(ctx context.Context) (net.Conn, error) {
	addr := net.JoinHostPort(c.server, strconv.Itoa(int(c.serverPort)))
	if c.dialTCP != nil {
		conn, err := c.dialTCP(ctx, addr)
		if err != nil {
			return nil, err
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		return conn, nil
	}
	d := net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	return conn, nil
}

func (c *Client) openSession(ctx context.Context) (*session, error) {
	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	raw, err := c.dialUnderlyingTCP(dialCtx)
	if err != nil {
		return nil, err
	}

	var uc *utls.UConn
	if c.realityMode {
		uc, err = dialReality(dialCtx, raw, c.sni, c.realityPub, c.realityShortID)
		if err != nil {
			return nil, err
		}
	} else {
		expectedPin := c.certPin
		ucfg := &utls.Config{
			ServerName:         c.sni,
			InsecureSkipVerify: true,
			MinVersion:         utls.VersionTLS13,
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if len(rawCerts) == 0 {
					return errors.New("missing peer certificate")
				}
				got := sha256.Sum256(rawCerts[0])
				if subtle.ConstantTimeCompare(got[:], expectedPin[:]) != 1 {
					return errors.New("pinned cert_sha256 mismatch")
				}
				return nil
			},
		}

		uc = utls.UClient(raw, ucfg, utls.HelloChrome_Auto)
		if err := uc.HandshakeContext(dialCtx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		cs := uc.ConnectionState()
		if cs.Version != utls.VersionTLS13 {
			_ = uc.Close()
			return nil, errors.New("tls 1.3 required")
		}
		// HelloChrome_Auto sets RenegotiateOnceAsClient to emit Chrome's wire
		// renegotiation_info extension; TLS 1.3 forbids renegotiation, so clear it
		// post-handshake to unlock RFC 5705/8446 ExportKeyingMaterial.
		ucfg.Renegotiation = utls.RenegotiateNever
	}
	cs := uc.ConnectionState()
	ekm, err := cs.ExportKeyingMaterial(EKMLabel, nil, 32)
	if err != nil {
		_ = uc.Close()
		return nil, err
	}

	authMac := computeAuthHMAC(c.psk, ekm)

	// Clamp auth header padding strictly to server wire bounds [AuthPadMin, AuthPadMax].
	authLo := min(max(c.padMin, AuthPadMin), AuthPadMax)
	authHi := min(max(c.padMax, authLo), AuthPadMax)
	padLen := randomPadLen(authLo, authHi)
	req := make([]byte, 4+32+2+padLen)
	copy(req[0:4], AuthMagic[:])
	copy(req[4:36], authMac)
	binary.BigEndian.PutUint16(req[36:38], uint16(padLen))
	_, _ = rand.Read(req[38:])

	startAuth := time.Now()
	authDeadline := startAuth.Add(8 * time.Second)
	if dl, ok := dialCtx.Deadline(); ok && dl.Before(authDeadline) {
		authDeadline = dl
	}
	_ = uc.SetDeadline(authDeadline)
	if _, err := uc.Write(req); err != nil {
		_ = uc.Close()
		return nil, err
	}
	var respHdr [6]byte
	if _, err := io.ReadFull(uc, respHdr[:]); err != nil {
		_ = uc.Close()
		return nil, err
	}
	if !bytes.Equal(respHdr[0:4], AuthOKMagic[:]) {
		_ = uc.Close()
		return nil, errors.New("td-tls-1 auth rejected")
	}
	respPad := int(binary.BigEndian.Uint16(respHdr[4:6]))
	if respPad < RespPadMin || respPad > AuthPadMax {
		_ = uc.Close()
		return nil, ErrProtocol
	}
	var discard [AuthPadMax]byte
	if _, err := io.ReadFull(uc, discard[:respPad]); err != nil {
		_ = uc.Close()
		return nil, err
	}
	_ = uc.SetDeadline(time.Time{})

	rtt := time.Since(startAuth)
	if rtt > 0 {
		c.lastRttMicros.Store(rtt.Microseconds())
	}
	c.poolOpens.Add(1)
	return &session{conn: uc, lastUsed: time.Now()}, nil
}

func (c *Client) takeIdle() *session {
	c.poolMu.Lock()
	defer c.poolMu.Unlock()
	now := time.Now()
	for len(c.idle) > 0 {
		// FIFO keeps all idle sessions rotated and fresh.
		s := c.idle[0]
		copy(c.idle, c.idle[1:])
		c.idle[len(c.idle)-1] = nil
		c.idle = c.idle[:len(c.idle)-1]
		if now.Sub(s.lastUsed) >= c.idleTimeout {
			go s.closeGraceful()
			continue
		}
		return s
	}
	return nil
}

func (c *Client) putIdle(s *session) {
	if s == nil || s.conn == nil {
		return
	}
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		s.closeGraceful()
		return
	}
	_ = s.conn.SetDeadline(time.Time{})
	s.lastUsed = time.Now()
	c.poolMu.Lock()
	if len(c.idle) >= c.maxIdle {
		c.poolMu.Unlock()
		s.closeGraceful()
		return
	}
	c.idle = append(c.idle, s)
	c.poolMu.Unlock()
	c.telemMu.RLock()
	needInitTelem := !c.srvTelemOK
	c.telemMu.RUnlock()
	if needInitTelem {
		c.maybeRefreshTelemetryAsync()
	}
}

func (c *Client) acquireSession(ctx context.Context) (*session, error) {
	if s := c.takeIdle(); s != nil {
		c.poolHits.Add(1)
		c.triggerWarm()
		return s, nil
	}
	s, err := c.openSession(ctx)
	if err != nil {
		return nil, err
	}
	c.triggerWarm()
	return s, nil
}

func (c *Client) sendPing(s *session, timeout time.Duration) (time.Duration, error) {
	pad := randomPadLen(0, 16)
	req := make([]byte, 3+pad)
	req[0] = CmdPing
	binary.BigEndian.PutUint16(req[1:3], uint16(pad))
	if pad > 0 {
		_, _ = rand.Read(req[3:])
	}
	start := time.Now()
	_ = s.conn.SetDeadline(start.Add(timeout))
	defer s.conn.SetDeadline(time.Time{})
	if _, err := s.conn.Write(req); err != nil {
		return 0, err
	}
	var pong [1]byte
	if _, err := io.ReadFull(s.conn, pong[:]); err != nil {
		return 0, err
	}
	if pong[0] != StatusOK {
		return 0, ErrProtocol
	}
	rtt := time.Since(start)
	c.lastRttMicros.Store(rtt.Microseconds())
	return rtt, nil
}

func (c *Client) fetchServerTelemetry(s *session, timeout time.Duration) (ServerTelemetry, error) {
	pad := randomPadLen(0, 16)
	req := make([]byte, 3+pad)
	req[0] = CmdTelem
	binary.BigEndian.PutUint16(req[1:3], uint16(pad))
	if pad > 0 {
		_, _ = rand.Read(req[3:])
	}
	_ = s.conn.SetDeadline(time.Now().Add(timeout))
	defer s.conn.SetDeadline(time.Time{})
	if _, err := s.conn.Write(req); err != nil {
		return ServerTelemetry{}, err
	}
	var lb [2]byte
	if _, err := io.ReadFull(s.conn, lb[:]); err != nil {
		return ServerTelemetry{}, err
	}
	n := int(binary.BigEndian.Uint16(lb[:]))
	if n == 0 || n > 16384 {
		return ServerTelemetry{}, ErrProtocol
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(s.conn, buf); err != nil {
		return ServerTelemetry{}, err
	}
	var out ServerTelemetry
	if err := json.Unmarshal(buf, &out); err != nil {
		return ServerTelemetry{}, err
	}
	c.telemMu.Lock()
	c.srvTelem = out
	c.srvTelemOK = true
	c.srvTelemAt = time.Now()
	c.telemMu.Unlock()
	return out, nil
}

func (c *Client) maybeRefreshTelemetryAsync() {
	if !c.isAvailable() {
		return
	}
	c.telemMu.RLock()
	fresh := c.srvTelemOK && time.Since(c.srvTelemAt) < telemCacheTTL
	c.telemMu.RUnlock()
	if fresh || !c.telemFetching.CompareAndSwap(false, true) {
		return
	}
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		defer c.telemFetching.Store(false)
		s := c.takeIdle()
		if s == nil {
			return
		}
		if _, err := c.fetchServerTelemetry(s, 2*time.Second); err != nil {
			_ = s.conn.Close()
			c.triggerWarm()
			return
		}
		c.putIdle(s)
	}()
}

// RefreshTelemetry synchronously fetches fresh server telemetry over an idle
// (or newly opened) session. Primarily used in diagnostics and tests.
func (c *Client) RefreshTelemetry(ctx context.Context) (ServerTelemetry, error) {
	if !c.isAvailable() {
		return ServerTelemetry{}, ErrClosed
	}
	s, err := c.acquireSession(ctx)
	if err != nil {
		return ServerTelemetry{}, err
	}
	out, err := c.fetchServerTelemetry(s, 3*time.Second)
	if err != nil {
		_ = s.conn.Close()
		return ServerTelemetry{}, err
	}
	c.putIdle(s)
	return out, nil
}

func (c *Client) warmerLoop() {
	defer c.wg.Done()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	backoff := 500 * time.Millisecond
	nextRetry := time.Time{}

	warmStep := func() {
		now := time.Now()
		// 1. Prune expired sessions and keepalive-ping aging sessions.
		var stale []*session
		var toPing []*session
		c.poolMu.Lock()
		kept := c.idle[:0]
		for _, s := range c.idle {
			age := now.Sub(s.lastUsed)
			if age >= c.idleTimeout {
				stale = append(stale, s)
			} else if age >= c.idleTimeout/2 {
				toPing = append(toPing, s)
			} else {
				kept = append(kept, s)
			}
		}
		c.idle = kept
		c.poolMu.Unlock()

		for _, s := range stale {
			s.closeGraceful()
		}
		for _, s := range toPing {
			if c.ctx.Err() != nil {
				s.closeGraceful()
				continue
			}
			if _, err := c.sendPing(s, 3*time.Second); err != nil {
				_ = s.conn.Close()
			} else {
				c.putIdle(s)
			}
		}

		// 2. Refill idle pool up to minIdle when not closed.
		if !c.isAvailable() || now.Before(nextRetry) {
			return
		}
		need := c.minIdle - c.IdleCount()
		if need <= 0 {
			backoff = 500 * time.Millisecond
			c.maybeRefreshTelemetryAsync()
			return
		}
		var wg sync.WaitGroup
		var anyErr atomic.Bool
		for i := 0; i < need; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				s, err := c.openSession(c.ctx)
				if err != nil {
					anyErr.Store(true)
					return
				}
				c.putIdle(s)
			}()
		}
		wg.Wait()
		if anyErr.Load() {
			nextRetry = time.Now().Add(backoff)
			backoff *= 2
			if backoff > 15*time.Second {
				backoff = 15 * time.Second
			}
		} else {
			backoff = 500 * time.Millisecond
			nextRetry = time.Time{}
			c.maybeRefreshTelemetryAsync()
		}
	}

	warmStep()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-c.warmWake:
			warmStep()
		case <-ticker.C:
			warmStep()
		}
	}
}

func (c *Client) Stats() ClientStats {
	c.mu.Lock()
	closed := c.closed
	port := int(c.serverPort)
	c.mu.Unlock()

	if !closed {
		c.maybeRefreshTelemetryAsync()
	}

	idle := c.IdleCount()
	c.telemMu.RLock()
	st := c.srvTelem
	stOK := c.srvTelemOK
	c.telemMu.RUnlock()

	rttMs := math.Round(float64(c.lastRttMicros.Load())/100.0) / 10.0
	ready := !closed && (idle > 0 || c.activeStreams.Load() > 0 || stOK)
	return ClientStats{
		Configured:    true,
		Ready:         ready,
		ServerRev:     st.ServerRev,
		Port:          port,
		ActiveStreams: c.activeStreams.Load(),
		IdleSessions:  idle,
		PoolHits:      c.poolHits.Load(),
		PoolOpens:     c.poolOpens.Load(),
		LastRttMs:     rttMs,
		ServerTelemOK: stOK,
		SrvCC:         st.CC,
		SrvRttMs:      st.RttMs,
		SrvMinRttMs:   st.MinRttMs,
		SrvCwnd:       st.Cwnd,
		SrvRetransPct: st.RetransPct,
		SrvCpuBusy:    st.CpuBusy,
		SrvCpuSteal:   st.CpuSteal,
		SrvFqDropped:  st.FqDropped,
		SrvRmemMax:    st.RmemMax,
		SrvWmemMax:    st.WmemMax,
	}
}

func encodeTarget(dst Target) ([]byte, error) {
	if dst.Port == 0 {
		return nil, ErrProtocol
	}
	if dst.Addr.IsValid() {
		ip := dst.Addr.Unmap()
		if ip.Is4() {
			out := make([]byte, 1+4+2)
			out[0] = AtypIPv4
			a4 := ip.As4()
			copy(out[1:5], a4[:])
			binary.BigEndian.PutUint16(out[5:7], dst.Port)
			return out, nil
		}
		if ip.Is6() {
			out := make([]byte, 1+16+2)
			out[0] = AtypIPv6
			a16 := ip.As16()
			copy(out[1:17], a16[:])
			binary.BigEndian.PutUint16(out[17:19], dst.Port)
			return out, nil
		}
	}
	if dst.Host == "" || len(dst.Host) > 255 {
		return nil, ErrProtocol
	}
	out := make([]byte, 1+1+len(dst.Host)+2)
	out[0] = AtypDomain
	out[1] = byte(len(dst.Host))
	copy(out[2:2+len(dst.Host)], dst.Host)
	binary.BigEndian.PutUint16(out[2+len(dst.Host):], dst.Port)
	return out, nil
}

func (c *Client) DialTCP(ctx context.Context, dst Target) (net.Conn, error) {
	if !c.isAvailable() {
		return nil, ErrClosed
	}
	addrBytes, err := encodeTarget(dst)
	if err != nil {
		return nil, err
	}

	// Retry once on a stale pooled socket before failing.
	var sess *session
	for attempt := 0; attempt < 2; attempt++ {
		fromPool := false
		if attempt == 0 {
			if s := c.takeIdle(); s != nil {
				c.poolHits.Add(1)
				sess = s
				fromPool = true
			}
		}
		if sess == nil {
			s, err := c.openSession(ctx)
			if err != nil {
				return nil, err
			}
			sess = s
		}

		cmdLo := min(c.padMin, 128)
		cmdHi := min(c.padMax, 128)
		if cmdHi < cmdLo {
			cmdHi = cmdLo
		}
		pad := randomPadLen(cmdLo, cmdHi)
		req := make([]byte, 3+pad+len(addrBytes))
		req[0] = CmdTCP
		binary.BigEndian.PutUint16(req[1:3], uint16(pad))
		if pad > 0 {
			_, _ = rand.Read(req[3 : 3+pad])
		}
		copy(req[3+pad:], addrBytes)

		now := time.Now()
		deadline := now.Add(10 * time.Second)
		if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
			deadline = dl
		}
		if fromPool {
			remaining := deadline.Sub(now)
			if remaining > 0 {
				var poolBudget time.Duration
				if remaining < 1200*time.Millisecond {
					poolBudget = min(remaining, 600*time.Millisecond)
				} else {
					poolBudget = min(remaining/2, 2200*time.Millisecond)
				}
				deadline = now.Add(poolBudget)
			}
		}
		_ = sess.conn.SetDeadline(deadline)
		_, werr := sess.conn.Write(req)
		var st [1]byte
		var rerr error
		if werr == nil {
			_, rerr = io.ReadFull(sess.conn, st[:])
		}
		_ = sess.conn.SetDeadline(time.Time{})

		if werr != nil || rerr != nil {
			_ = sess.conn.Close()
			sess = nil
			if fromPool {
				continue
			}
			if werr != nil {
				return nil, werr
			}
			return nil, rerr
		}
		if st[0] != StatusOK {
			// Target dial failed on server; the TLS session itself is clean and reusable.
			c.putIdle(sess)
			return nil, errors.New("remote tcp dial failed")
		}
		break
	}

	c.activeStreams.Add(1)
	c.triggerWarm()
	return &tcpStream{
		owner:  c,
		sess:   sess,
		remote: dst.TCPAddr(),
		readB:  make([]byte, MaxFramePayload),
	}, nil
}

type tcpStream struct {
	owner  *Client
	sess   *session
	remote net.Addr

	readMu  sync.Mutex
	readB   []byte
	pending []byte
	gotFin  bool

	writeMu     sync.Mutex
	writeCount  int
	sentFin     bool
	closed      bool
	dirty       atomic.Bool
	releaseOnce sync.Once
}

func (s *tcpStream) Read(b []byte) (int, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()
	if len(s.pending) > 0 {
		n := copy(b, s.pending)
		s.pending = s.pending[n:]
		return n, nil
	}
	if s.gotFin {
		return 0, io.EOF
	}
	for {
		ftype, n, err := readFrame(s.sess.conn, s.readB)
		if err != nil {
			s.dirty.Store(true)
			return 0, err
		}
		switch ftype {
		case FrameData:
			if n == 0 {
				continue
			}
			copied := copy(b, s.readB[:n])
			if copied < n {
				s.pending = append(s.pending[:0], s.readB[copied:n]...)
			}
			return copied, nil
		case FramePad:
			continue
		case FrameFin:
			s.gotFin = true
			return 0, io.EOF
		case FrameRst:
			s.dirty.Store(true)
			return 0, io.ErrUnexpectedEOF
		default:
			s.dirty.Store(true)
			return 0, ErrProtocol
		}
	}
}

func (s *tcpStream) Write(b []byte) (int, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.sentFin || s.closed {
		return 0, net.ErrClosed
	}
	if len(b) == 0 {
		return 0, nil
	}
	pktIdx := s.writeCount
	s.writeCount++
	if err := writeObfuscatedData(s.sess.conn, pktIdx, b, s.owner.padMin, s.owner.padMax); err != nil {
		s.dirty.Store(true)
		return 0, err
	}
	return len(b), nil
}

func (s *tcpStream) CloseWrite() error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.sentFin || s.closed {
		return nil
	}
	s.sentFin = true
	if s.dirty.Load() {
		return nil
	}
	if err := writeFrame(s.sess.conn, FrameFin, nil); err != nil {
		s.dirty.Store(true)
		return err
	}
	return nil
}

func (s *tcpStream) Close() error {
	var retErr error
	s.releaseOnce.Do(func() {
		defer s.owner.activeStreams.Add(-1)

		s.writeMu.Lock()
		alreadySentFin := s.sentFin
		s.sentFin = true
		s.closed = true
		if !alreadySentFin && !s.dirty.Load() {
			_ = s.sess.conn.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
			if err := writeFrame(s.sess.conn, FrameFin, nil); err != nil {
				s.dirty.Store(true)
			}
			_ = s.sess.conn.SetWriteDeadline(time.Time{})
		}
		s.writeMu.Unlock()

		// Coordinate with any blocked Read by setting a brief drain deadline.
		// If server already sent FRAME_FIN (or sends it within 350ms and <= 64 KiB),
		// return the warm TLS connection directly to the idle pool.
		if !s.dirty.Load() {
			_ = s.sess.conn.SetReadDeadline(time.Now().Add(350 * time.Millisecond))
			s.readMu.Lock()
			if !s.gotFin && !s.dirty.Load() {
				drained := 0
				for drained <= 65536 {
					ftype, n, err := readFrame(s.sess.conn, s.readB)
					if err != nil {
						s.dirty.Store(true)
						break
					}
					if ftype == FrameFin {
						s.gotFin = true
						break
					}
					if ftype == FrameRst {
						s.dirty.Store(true)
						break
					}
					drained += n
				}
				if !s.gotFin {
					s.dirty.Store(true)
				}
			}
			reusable := s.gotFin && !s.dirty.Load()
			s.readMu.Unlock()

			if reusable {
				_ = s.sess.conn.SetDeadline(time.Time{})
				s.owner.putIdle(s.sess)
				s.owner.triggerWarm()
				return
			}
		}

		retErr = s.sess.conn.Close()
		s.owner.triggerWarm()
	})
	return retErr
}

func (s *tcpStream) LocalAddr() net.Addr                { return s.sess.conn.LocalAddr() }
func (s *tcpStream) RemoteAddr() net.Addr               { return s.remote }
func (s *tcpStream) SetDeadline(tm time.Time) error     { return s.sess.conn.SetDeadline(tm) }
func (s *tcpStream) SetReadDeadline(tm time.Time) error { return s.sess.conn.SetReadDeadline(tm) }
func (s *tcpStream) SetWriteDeadline(tm time.Time) error {
	return s.sess.conn.SetWriteDeadline(tm)
}

type PacketConn struct {
	owner      *Client
	sess       *session
	defaultDst Target

	readMu      sync.Mutex
	readB       []byte
	gotFin      bool
	writeMu     sync.Mutex
	closed      bool
	dirty       atomic.Bool
	releaseOnce sync.Once
}

func (c *Client) OpenUDP(ctx context.Context, dst Target) (*PacketConn, error) {
	if !c.isAvailable() {
		return nil, ErrClosed
	}
	sess, err := c.acquireSession(ctx)
	if err != nil {
		return nil, err
	}
	cmdLo := min(c.padMin, 64)
	cmdHi := min(c.padMax, 64)
	if cmdHi < cmdLo {
		cmdHi = cmdLo
	}
	pad := randomPadLen(cmdLo, cmdHi)
	req := make([]byte, 3+pad)
	req[0] = CmdUDP
	binary.BigEndian.PutUint16(req[1:3], uint16(pad))
	if pad > 0 {
		_, _ = rand.Read(req[3:])
	}
	_ = sess.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err = sess.conn.Write(req)
	_ = sess.conn.SetWriteDeadline(time.Time{})
	if err != nil {
		_ = sess.conn.Close()
		return nil, err
	}
	c.activeStreams.Add(1)
	return &PacketConn{
		owner:      c,
		sess:       sess,
		defaultDst: dst,
		readB:      make([]byte, MaxFramePayload),
	}, nil
}

func (u *PacketConn) Read(b []byte) (int, error) {
	n, _, err := u.ReadFrom(b)
	return n, err
}

func (u *PacketConn) Write(b []byte) (int, error) {
	return u.writeDatagram(b, u.defaultDst)
}

func (u *PacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	u.readMu.Lock()
	defer u.readMu.Unlock()
	if u.gotFin {
		return 0, nil, io.EOF
	}
	for {
		ftype, n, err := readFrame(u.sess.conn, u.readB)
		if err != nil {
			u.dirty.Store(true)
			return 0, nil, err
		}
		switch ftype {
		case FrameData:
			host, port, ip, payload, derr := decodeUDPDatagram(u.readB[:n])
			if derr != nil {
				continue
			}
			src := Target{Addr: ip, Host: host, Port: port}
			copied := copy(b, payload)
			return copied, src.UDPAddr(), nil
		case FramePad:
			continue
		case FrameFin:
			u.gotFin = true
			return 0, nil, io.EOF
		case FrameRst:
			u.dirty.Store(true)
			return 0, nil, io.ErrUnexpectedEOF
		default:
			u.dirty.Store(true)
			return 0, nil, ErrProtocol
		}
	}
}

func (u *PacketConn) writeDatagram(b []byte, dst Target) (int, error) {
	addrBytes, err := encodeTarget(dst)
	if err != nil {
		return 0, err
	}
	if len(addrBytes)+len(b) > MaxFramePayload {
		return 0, errors.New("udp datagram too large")
	}
	payload := make([]byte, len(addrBytes)+len(b))
	copy(payload, addrBytes)
	copy(payload[len(addrBytes):], b)

	u.writeMu.Lock()
	defer u.writeMu.Unlock()
	if u.closed {
		return 0, net.ErrClosed
	}
	if err := writeFrame(u.sess.conn, FrameData, payload); err != nil {
		u.dirty.Store(true)
		return 0, err
	}
	return len(b), nil
}

func (u *PacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if addr == nil {
		return 0, ErrProtocol
	}
	var dst Target
	switch a := addr.(type) {
	case *net.UDPAddr:
		if ip, ok := netip.AddrFromSlice(a.IP); ok {
			dst = Target{Addr: ip.Unmap(), Port: uint16(a.Port)}
		}
	default:
		if ap, err := netip.ParseAddrPort(addr.String()); err == nil {
			dst = Target{Addr: ap.Addr().Unmap(), Port: ap.Port()}
		} else {
			h, pStr, splitErr := net.SplitHostPort(addr.String())
			if splitErr != nil {
				return 0, ErrProtocol
			}
			p, pErr := strconv.ParseUint(pStr, 10, 16)
			if pErr != nil {
				return 0, ErrProtocol
			}
			dst = Target{Host: h, Port: uint16(p)}
		}
	}
	return u.writeDatagram(b, dst)
}

func (u *PacketConn) Close() error {
	var retErr error
	u.releaseOnce.Do(func() {
		defer u.owner.activeStreams.Add(-1)

		u.writeMu.Lock()
		u.closed = true
		if !u.dirty.Load() {
			_ = u.sess.conn.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
			if err := writeFrame(u.sess.conn, FrameFin, nil); err != nil {
				u.dirty.Store(true)
			}
			_ = u.sess.conn.SetWriteDeadline(time.Time{})
		}
		u.writeMu.Unlock()

		if !u.dirty.Load() {
			_ = u.sess.conn.SetReadDeadline(time.Now().Add(350 * time.Millisecond))
			u.readMu.Lock()
			if !u.gotFin && !u.dirty.Load() {
				for i := 0; i < 64; i++ {
					ftype, _, err := readFrame(u.sess.conn, u.readB)
					if err != nil {
						u.dirty.Store(true)
						break
					}
					if ftype == FrameFin {
						u.gotFin = true
						break
					}
					if ftype == FrameRst {
						u.dirty.Store(true)
						break
					}
				}
			}
			reusable := u.gotFin && !u.dirty.Load()
			u.readMu.Unlock()
			if reusable {
				_ = u.sess.conn.SetDeadline(time.Time{})
				u.owner.putIdle(u.sess)
				u.owner.triggerWarm()
				return
			}
		}

		retErr = u.sess.conn.Close()
		u.owner.triggerWarm()
	})
	return retErr
}

func (u *PacketConn) LocalAddr() net.Addr                { return u.sess.conn.LocalAddr() }
func (u *PacketConn) RemoteAddr() net.Addr               { return u.defaultDst.UDPAddr() }
func (u *PacketConn) SetDeadline(tm time.Time) error     { return u.sess.conn.SetDeadline(tm) }
func (u *PacketConn) SetReadDeadline(tm time.Time) error { return u.sess.conn.SetReadDeadline(tm) }
func (u *PacketConn) SetWriteDeadline(tm time.Time) error {
	return u.sess.conn.SetWriteDeadline(tm)
}
