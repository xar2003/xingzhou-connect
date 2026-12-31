//go:build xz_tls && !xz_awg && !xz_tcp

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/xar2003/xingzhou-connect/engine/internal/tdtls"
)

const flavor = "tls"

func runFetchSub(r io.Reader, w io.Writer) error {
	buf, err := io.ReadAll(io.LimitReader(r, 2049))
	defer clear(buf)
	if err != nil || len(buf) == 0 || len(buf) > 2048 {
		return errors.New("SUB_INVALID_URI")
	}
	trimmed := bytes.TrimSuffix(bytes.TrimSuffix(buf, []byte("\n")), []byte("\r"))
	if bytes.ContainsAny(trimmed, "\r\n") {
		return errors.New("SUB_INVALID_URI")
	}
	params, err := tdtls.ParseSubURI(strings.TrimSpace(string(trimmed)))
	if err != nil {
		return errors.New("SUB_INVALID_URI")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	payload, err := tdtls.FetchSubscription(ctx, tdtls.SubFetchConfig{
		Host:       params.Host,
		Port:       params.Port,
		SNI:        params.SNI,
		CertSHA256: params.CertSHA256,
		RealityPublicKey: params.RealityPublicKey,
		RealityShortID:   params.RealityShortID,
		SubToken:   params.SubToken,
		DialTCP:    subDialTCP,
	})
	clear(params.SubToken[:])
	if err != nil {
		switch {
		case errors.Is(err, tdtls.ErrSubCertMismatch):
			return errors.New("SUB_CERT_MISMATCH")
		case errors.Is(err, tdtls.ErrSubAuthRejected):
			return errors.New("SUB_AUTH_OR_REVOKED")
		case errors.Is(err, tdtls.ErrSubConnectFailed):
			return errors.New("SUB_CONNECT_FAILED")
		default:
			return errors.New("SUB_PROTOCOL_ERROR")
		}
	}
	defer clear(payload)
	if _, err := w.Write(payload); err != nil {
		return errors.New("SUB_PROTOCOL_ERROR")
	}
	if _, err := w.Write([]byte("\n")); err != nil {
		return errors.New("SUB_PROTOCOL_ERROR")
	}
	return nil
}

var (
	_ adapter.Lifecycle               = (*tlsOutbound)(nil)
	_ adapter.InterfaceUpdateListener = (*tlsOutbound)(nil)
	_ tlsTelemetrySource              = (*tlsOutbound)(nil)
	_ poolResetter                    = (*tlsOutbound)(nil)
)

type xzTLSOptions struct {
	option.DialerOptions
	Server          string `json:"server"`
	ServerPort      uint16 `json:"server_port"`
	SNI             string `json:"sni"`
	CertSHA256      string `json:"cert_sha256"`
	RealityPublicKey string `json:"reality_public_key,omitempty"`
	RealityShortID   string `json:"reality_short_id,omitempty"`
	PSKHex          string `json:"psk_hex"`
	MinIdleSessions int    `json:"min_idle_sessions"`
	MaxIdleSessions int    `json:"max_idle_sessions"`
	IdleTimeoutSec  int    `json:"idle_timeout_sec"`
	PaddingMin      int    `json:"padding_min"`
	PaddingMax      int    `json:"padding_max"`
}

type tlsOutbound struct {
	outbound.Adapter
	client *tdtls.Client
}

func register(o *outbound.Registry, _ *endpoint.Registry) {
	outbound.Register[xzTLSOptions](o, "xz-tls", func(ctx context.Context, _ adapter.Router, _ log.ContextLogger, tag string, opt xzTLSOptions) (adapter.Outbound, error) {
		return newTLSOutbound(ctx, tag, opt)
	})
}

func (p profile) outlet(c obj) {
	outbounds := append(c["outbounds"].([]obj), obj{
		"type":                    "xz-tls",
		"tag":                     "proxy",
		"server":                  p.Host,
		"server_port":             p.Port,
		"sni":                     p.TlsSni,
		"cert_sha256":             p.TlsCertSha256,
		"reality_public_key":      p.TlsRealityPublicKey,
		"reality_short_id":        p.TlsRealityShortId,
		"psk_hex":                 p.TlsPskHex,
		"min_idle_sessions":       p.TlsMinIdle,
		"max_idle_sessions":       p.TlsMaxIdle,
		"idle_timeout_sec":        p.TlsIdleTimeoutSec,
		"padding_min":             p.TlsPaddingMin,
		"padding_max":             p.TlsPaddingMax,
		"bind_interface":          p.Uplink,
		"connect_timeout":         "8s",
		"tcp_keep_alive":          "30s",
		"tcp_keep_alive_interval": "15s",
	})
	if p.Secondary != nil {
		s := p.Secondary
		outbounds = append(outbounds, obj{
			"type":                    "xz-tls",
			"tag":                     "secondary",
			"server":                  s.Host,
			"server_port":             s.Port,
			"sni":                     s.TlsSni,
			"cert_sha256":             s.TlsCertSha256,
			"reality_public_key":      s.TlsRealityPublicKey,
			"reality_short_id":        s.TlsRealityShortId,
			"psk_hex":                 s.TlsPskHex,
			"min_idle_sessions":       s.TlsMinIdle,
			"max_idle_sessions":       s.TlsMaxIdle,
			"idle_timeout_sec":        s.TlsIdleTimeoutSec,
			"padding_min":             s.TlsPaddingMin,
			"padding_max":             s.TlsPaddingMax,
			"bind_interface":          p.Uplink,
			"connect_timeout":         "8s",
			"tcp_keep_alive":          "30s",
			"tcp_keep_alive_interval": "15s",
		})
	}
	c["outbounds"] = outbounds
}

func newTLSOutbound(ctx context.Context, tag string, opt xzTLSOptions) (*tlsOutbound, error) {
	outerDialer, err := dialer.NewDefault(ctx, opt.DialerOptions)
	if err != nil {
		return nil, err
	}
	serverDst := M.ParseSocksaddrHostPort(opt.Server, opt.ServerPort)
	cli, err := tdtls.NewClient(tdtls.ClientConfig{
		Server:          opt.Server,
		ServerPort:      opt.ServerPort,
		SNI:             opt.SNI,
		CertSHA256:      opt.CertSHA256,
		RealityPublicKey: opt.RealityPublicKey,
		RealityShortID:   opt.RealityShortID,
		PSKHex:          opt.PSKHex,
		MinIdleSessions: opt.MinIdleSessions,
		MaxIdleSessions: opt.MaxIdleSessions,
		IdleTimeoutSec:  opt.IdleTimeoutSec,
		PaddingMin:      opt.PaddingMin,
		PaddingMax:      opt.PaddingMax,
		DialTCP: func(dialCtx context.Context, _ string) (net.Conn, error) {
			return outerDialer.DialContext(dialCtx, N.NetworkTCP, serverDst)
		},
	})
	if err != nil {
		return nil, invalid
	}
	return &tlsOutbound{
		Adapter: outbound.NewAdapter("xz-tls", tag, []string{N.NetworkTCP, N.NetworkUDP}, nil),
		client:  cli,
	}, nil
}

func (t *tlsOutbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage == adapter.StartStateInitialize {
		scope.Add(func() error {
			return t.client.Close()
		})
	}
	if stage == adapter.StartStateStart {
		t.client.StartWarmer()
	}
	return nil
}

func (t *tlsOutbound) InterfaceUpdated(_ context.Context) {
	t.client.ResetPool()
}

func (t *tlsOutbound) ResetPool() {
	t.client.ResetPool()
}

func socksToTarget(dst M.Socksaddr) tdtls.Target {
	dst = dst.Unwrap()
	return tdtls.Target{
		Addr: dst.Addr,
		Host: dst.Fqdn,
		Port: dst.Port,
	}
}

func (t *tlsOutbound) DialContext(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		return t.client.DialTCP(ctx, socksToTarget(dst))
	case N.NetworkUDP:
		return t.client.OpenUDP(ctx, socksToTarget(dst))
	default:
		return nil, invalid
	}
}

func (t *tlsOutbound) ListenPacket(ctx context.Context, dst M.Socksaddr) (net.PacketConn, error) {
	return t.client.OpenUDP(ctx, socksToTarget(dst))
}

func (t *tlsOutbound) telemetrySnapshot() TelemetryTLS {
	st := t.client.Stats()
	return TelemetryTLS{
		Configured:    st.Configured,
		Ready:         st.Ready,
		ServerRev:     st.ServerRev,
		Port:          st.Port,
		ActiveStreams: st.ActiveStreams,
		IdleSessions:  st.IdleSessions,
		PoolHits:      st.PoolHits,
		PoolOpens:     st.PoolOpens,
		LastRttMs:     st.LastRttMs,
		ServerTelemOK: st.ServerTelemOK,
		SrvCC:         st.SrvCC,
		SrvRttMs:      st.SrvRttMs,
		SrvMinRttMs:   st.SrvMinRttMs,
		SrvCwnd:       st.SrvCwnd,
		SrvRetransPct: st.SrvRetransPct,
		SrvCpuBusy:    st.SrvCpuBusy,
		SrvCpuSteal:   st.SrvCpuSteal,
		SrvFqDropped:  st.SrvFqDropped,
		SrvRmemMax:    st.SrvRmemMax,
		SrvWmemMax:    st.SrvWmemMax,
	}
}
