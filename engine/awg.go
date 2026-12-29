//go:build xz_awg && !xz_tcp && !xz_tls

package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	sbBufio "github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

const flavor = "awg"

func runFetchSub(_ io.Reader, _ io.Writer) error {
	return errors.New("SUB_UNSUPPORTED_FLAVOR")
}

var _ adapter.InterfaceUpdateListener = (*awg)(nil)

type awgOptions struct{ Profile profile }
type awg struct {
	outbound.Adapter
	bind       *fixedBind
	dev        *device.Device
	network    *netstack.Net
	dnsRouter  adapter.DNSRouter
	inner      netip.Addr
	bindAccess sync.Mutex
	started    atomic.Bool
}

func register(o *outbound.Registry, _ *endpoint.Registry) {
	outbound.Register[awgOptions](o, "xz-awg", func(ctx context.Context, _ adapter.Router, _ log.ContextLogger, tag string, opt awgOptions) (adapter.Outbound, error) {
		return newAWG(ctx, tag, opt.Profile)
	})
}
func (p profile) outlet(c obj) {
	p.Apps, p.Sites = nil, nil
	c["outbounds"] = append(c["outbounds"].([]obj), obj{"type": "xz-awg", "tag": "proxy", "Profile": p})
}

// IpcSet accepts newline-separated values. Only validated protocol fields and
// canonical keys are rendered. Never forward raw .conf contents.
func newAWG(ctx context.Context, tag string, p profile) (*awg, error) {
	inner, e := netip.ParseAddr(p.Address)
	if e != nil {
		return nil, invalid
	}
	dns, e := netip.ParseAddr(p.DNS)
	if e != nil {
		return nil, invalid
	}
	host, e := netip.ParseAddr(p.Host)
	if e != nil {
		return nil, invalid
	}
	source, e := netip.ParseAddr(p.Source)
	if e != nil && p.Source != "" {
		return nil, invalid
	}
	b := &fixedBind{Pin: pin, Local: netip.AddrPortFrom(source, 0), Peer: netip.AddrPortFrom(host, uint16(p.Port)), Index: p.Index}
	t, n, e := netstack.CreateNetTUN([]netip.Addr{inner}, []netip.Addr{dns}, p.MTU)
	if e != nil {
		return nil, e
	}
	<-t.Events() // suppress interface-up until validation and explicit Start
	d := device.NewDevice(t, b, device.NewLogger(device.LogLevelSilent, ""))
	secret, _ := base64.StdEncoding.DecodeString(p.PrivateKey)
	pub, _ := base64.StdEncoding.DecodeString(p.PublicKey)
	defer clear(secret)
	var config strings.Builder
	fmt.Fprintf(&config, "private_key=%x\nlisten_port=0\n", secret)
	names := make([]string, 0, len(p.Parameters))
	for k := range p.Parameters {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		fmt.Fprintf(&config, "%s=%s\n", k, p.Parameters[k])
	}
	fmt.Fprintf(&config, "replace_peers=true\npublic_key=%x\n", pub)
	if p.PresharedKey != "" {
		psk, _ := base64.StdEncoding.DecodeString(p.PresharedKey)
		fmt.Fprintf(&config, "preshared_key=%x\n", psk)
		clear(psk)
	}
	fmt.Fprintf(&config, "allowed_ip=0.0.0.0/0\nendpoint=%s\npersistent_keepalive_interval=%d\n", b.Peer, p.Keepalive)
	if d.IpcSet(config.String()) != nil {
		d.Close()
		return nil, invalid
	}
	return &awg{
		Adapter:   outbound.NewAdapter("xz-awg", tag, []string{N.NetworkTCP, N.NetworkUDP}, nil),
		dev:       d,
		bind:      b,
		network:   n,
		dnsRouter: service.FromContext[adapter.DNSRouter](ctx),
		inner:     inner,
	}, nil
}

func (a *awg) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage == adapter.StartStateInitialize {
		scope.Add(func() error {
			a.bindAccess.Lock()
			a.started.Store(false)
			a.bindAccess.Unlock()
			a.dev.Close()
			return nil
		})
	}
	if stage == adapter.StartStateStart {
		if err := a.dev.Up(); err != nil {
			return err
		}
		a.started.Store(true)
		return nil
	}
	return nil
}

func (a *awg) InterfaceUpdated(ctx context.Context) {
	if !a.started.Load() {
		return
	}
	go func() {
		a.bindAccess.Lock()
		defer a.bindAccess.Unlock()
		if ctx.Err() != nil || !a.started.Load() {
			return
		}
		_ = a.dev.BindUpdate()
	}()
}

func (a *awg) resolveV4(ctx context.Context, fqdn string) ([]netip.Addr, error) {
	if a.dnsRouter == nil {
		return nil, invalid
	}
	ips, err := a.dnsRouter.Lookup(ctx, fqdn, adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv4Only})
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if ip.Is4() {
			out = append(out, ip)
		}
	}
	if len(out) == 0 {
		return nil, invalid
	}
	return out, nil
}

func (a *awg) DialContext(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	var proto string
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		proto = "tcp4"
	case N.NetworkUDP:
		proto = "udp4"
	default:
		return nil, invalid
	}
	if dst.IsDomain() {
		ips, err := a.resolveV4(ctx, dst.Fqdn)
		if err != nil {
			return nil, err
		}
		var lastErr error
		for _, ip := range ips {
			c, err := a.network.DialContext(ctx, proto, netip.AddrPortFrom(ip, dst.Port).String())
			if err == nil {
				return c, nil
			}
			lastErr = err
			if ctx.Err() != nil {
				break
			}
		}
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, invalid
	}
	if !dst.Addr.Is4() {
		return nil, invalid
	}
	return a.network.DialContext(ctx, proto, dst.String())
}

func (a *awg) ListenPacket(ctx context.Context, dst M.Socksaddr) (net.PacketConn, error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	pc, err := a.network.ListenUDPAddrPort(netip.AddrPortFrom(a.inner, 0))
	if err != nil {
		return nil, err
	}
	if dst.IsDomain() {
		ips, err := a.resolveV4(ctx, dst.Fqdn)
		if err != nil {
			_ = pc.Close()
			return nil, err
		}
		return sbBufio.NewNATPacketConn(sbBufio.NewPacketConn(pc), M.SocksaddrFrom(ips[0], dst.Port), dst), nil
	}
	return pc, nil
}
