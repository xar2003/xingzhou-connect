//go:build xz_tls && !xz_awg && !xz_tcp

package main

import (
	"context"
	"net"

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

var (
	_ adapter.Lifecycle               = (*tlsOutbound)(nil)
	_ adapter.InterfaceUpdateListener = (*tlsOutbound)(nil)
	_ tlsTelemetrySource              = (*tlsOutbound)(nil)
)

type xzTLSOptions struct {
	option.DialerOptions
	Server          string `json:"server"`
	ServerPort      uint16 `json:"server_port"`
	SNI             string `json:"sni"`
	CertSHA256      string `json:"cert_sha256"`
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
	c["outbounds"] = append(c["outbounds"].([]obj), obj{
		"type":                    "xz-tls",
		"tag":                     "proxy",
		"server":                  p.Host,
		"server_port":             p.Port,
		"sni":                     p.TlsSni,
		"cert_sha256":             p.TlsCertSha256,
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
