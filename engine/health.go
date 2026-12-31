package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/xar2003/xingzhou-connect/engine/internal/addresses"
)

type probeResult struct {
	state string
	ms    int64
}

type healthAttempt func(context.Context, string) probeResult

func probeRank(state string) int {
	switch state {
	case "VERIFIED":
		return 4
	case "CERT_FAILED":
		return 3
	case "TLS_FAILED":
		return 2
	case "TCP_FAILED":
		return 1
	default:
		return 0
	}
}

// Preserve legacy 3-state LAN trial reporting for existing qualification tooling.
func trialState(state string) string {
	switch state {
	case "VERIFIED", "DNS_FAILED":
		return state
	default:
		return "TLS_FAILED"
	}
}

func elapsedMS(started time.Time) int64 {
	ms := time.Since(started).Milliseconds()
	if ms < 0 {
		return 0
	}
	return ms
}

// Track bytes read from the remote peer during TLS handshake so zero-byte
// failures (RST, silent drop, immediate EOF) classify as TCP_FAILED.
type readObserverConn struct {
	net.Conn
	bytesRead atomic.Int64
}

func (c *readObserverConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.bytesRead.Add(int64(n))
	}
	return n, err
}

func classifyTLSError(err error, bytesRead int64) string {
	if bytesRead == 0 {
		return "TCP_FAILED"
	}
	var (
		certVerify    *tls.CertificateVerificationError
		unknownAuth   x509.UnknownAuthorityError
		hostnameErr   x509.HostnameError
		certInvalid   x509.CertificateInvalidError
		sysRoots      x509.SystemRootsError
		constraintErr x509.ConstraintViolationError
		critExt       x509.UnhandledCriticalExtension
		insecureAlg   x509.InsecureAlgorithmError
	)
	if errors.As(err, &certVerify) ||
		errors.As(err, &unknownAuth) ||
		errors.As(err, &hostnameErr) ||
		errors.As(err, &certInvalid) ||
		errors.As(err, &sysRoots) ||
		errors.As(err, &constraintErr) ||
		errors.As(err, &critExt) ||
		errors.As(err, &insecureAlg) {
		return "CERT_FAILED"
	}
	return "TLS_FAILED"
}

// Use a second independent name only after failure. LAN qualification always
// exercises both. A failed destination never disconnects an existing tunnel.
func assess(ctx context.Context, try healthAttempt, report io.Writer) probeResult {
	best := probeResult{state: "DNS_FAILED"}
	hasBest := false
	for i, host := range []string{"www.microsoft.com", "www.apple.com"} {
		check, cancel := context.WithTimeout(ctx, 5*time.Second)
		r := try(check, host)
		cancel()
		if report != nil {
			fmt.Fprintln(report, "PROBE", i+1, trialState(r.state))
		}
		if !hasBest || probeRank(r.state) > probeRank(best.state) {
			best = r
			hasBest = true
		}
		if r.state == "VERIFIED" && report == nil {
			break
		}
		if ctx.Err() != nil {
			break
		}
	}
	return best
}

func probeHost(
	ctx context.Context,
	host string,
	serverHost netip.Addr,
	lookup func(context.Context, string) ([]netip.Addr, error),
	dial func(context.Context, string, M.Socksaddr) (net.Conn, error),
	baseTLS *tls.Config,
) probeResult {
	started := time.Now()
	ips, err := lookup(ctx, host)
	if err != nil || len(ips) == 0 {
		return probeResult{state: "DNS_FAILED", ms: elapsedMS(started)}
	}
	candidates := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if !addresses.Public(ip) || (serverHost.IsValid() && ip == serverHost) {
			continue
		}
		candidates = append(candidates, ip)
	}
	if len(candidates) == 0 {
		return probeResult{state: "DNS_FAILED", ms: elapsedMS(started)}
	}
	best := "TCP_FAILED"
	for idx, ip := range candidates {
		if ctx.Err() != nil {
			break
		}
		attemptCtx := ctx
		var cancel context.CancelFunc
		if idx < len(candidates)-1 {
			if deadline, ok := ctx.Deadline(); ok {
				rem := time.Until(deadline)
				share := rem / time.Duration(len(candidates)-idx)
				if share < 1500*time.Millisecond {
					share = 1500 * time.Millisecond
				}
				if share < rem {
					attemptCtx, cancel = context.WithTimeout(ctx, share)
				}
			}
		}
		dst := M.SocksaddrFromNetIP(netip.AddrPortFrom(ip, 443))
		conn, dialErr := dial(attemptCtx, "tcp", dst)
		if dialErr != nil {
			if cancel != nil {
				cancel()
			}
			continue
		}
		obs := &readObserverConn{Conn: conn}
		var tlsCfg *tls.Config
		if baseTLS != nil {
			tlsCfg = baseTLS.Clone()
			tlsCfg.ServerName = host
			if tlsCfg.MinVersion == 0 {
				tlsCfg.MinVersion = tls.VersionTLS12
			}
		} else {
			tlsCfg = &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
		}
		sock := tls.Client(obs, tlsCfg)
		tlsErr := sock.HandshakeContext(attemptCtx)
		_ = conn.Close()
		if cancel != nil {
			cancel()
		}
		if tlsErr == nil {
			return probeResult{state: "VERIFIED", ms: elapsedMS(started)}
		}
		if st := classifyTLSError(tlsErr, obs.bytesRead.Load()); probeRank(st) > probeRank(best) {
			best = st
		}
	}
	return probeResult{state: best, ms: elapsedMS(started)}
}

func probeOutbound(
	ctx context.Context,
	b *engineBox,
	outboundTag string,
	dnsTransport adapter.DNSTransport,
	serverHost netip.Addr,
	report io.Writer,
) probeResult {
	out, ok := b.Outbound().Outbound(outboundTag)
	if !ok {
		return probeResult{state: "TCP_FAILED"}
	}
	if b.dnsRouter == nil || dnsTransport == nil {
		return probeResult{state: "DNS_FAILED"}
	}
	return assess(ctx, func(ctx context.Context, host string) probeResult {
		return probeHost(
			ctx,
			host,
			serverHost,
			func(ctx context.Context, domain string) ([]netip.Addr, error) {
				return b.dnsRouter.Lookup(ctx, domain, adapter.DNSQueryOptions{
					Transport:             dnsTransport,
					Strategy:              C.DomainStrategyIPv4Only,
					DisableCache:          true,
					DisableReverseMapping: true,
				})
			},
			out.DialContext,
			nil,
		)
	}, report)
}

// Query the configured tunnel DNS transport. Never fall back to the system
// resolver and never contact local, special-use, server-reflected or metadata addresses.
func probe(ctx context.Context, b *engineBox, report io.Writer) probeResult {
	res := probeOutbound(ctx, b, "proxy", b.privateDNS, b.serverHost, report)
	if report == nil {
		res = classifyOuterBlock(ctx, b, res, b.serverHost, b.serverPort)
	}
	return res
}

func probeSecondary(ctx context.Context, b *engineBox) probeResult {
	res := probeOutbound(ctx, b, "secondary", b.secondaryDNS, b.secondaryHost, nil)
	return classifyOuterBlock(ctx, b, res, b.secondaryHost, b.secondaryPort)
}

// outerPortCheck dials host:port directly over the physical uplink. Tests may
// replace it; production uses the uplink-bound "direct" outbound.
var outerPortCheck = func(ctx context.Context, b *engineBox, host netip.Addr, port uint16) bool {
	if b == nil || b.Box == nil {
		return true
	}
	out, ok := b.Outbound().Outbound("direct")
	if !ok {
		return true
	}
	conn, err := out.DialContext(ctx, "tcp", M.SocksaddrFromNetIP(netip.AddrPortFrom(host, port)))
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// classifyOuterBlock turns a tunnel-side DNS_FAILED into PORT_BLOCKED when the
// server's outer TCP port itself does not answer over the physical uplink, so
// users see the real cause instead of a misleading DNS warning.
func classifyOuterBlock(ctx context.Context, b *engineBox, res probeResult, host netip.Addr, port uint16) probeResult {
	if res.state != "DNS_FAILED" || b == nil || (b.mode != "tls" && b.mode != "tcp") || !host.IsValid() || port == 0 {
		return res
	}
	check, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	if !outerPortCheck(check, b, host, port) {
		return probeResult{state: "PORT_BLOCKED", ms: res.ms}
	}
	return res
}
