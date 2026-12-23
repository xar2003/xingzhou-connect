//go:build xz_awg && !xz_tcp

package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"net"
	"net/netip"
	"sort"
	"strings"
)

const flavor = "awg"

type awgOptions struct{ Profile profile }
type awg struct {
	outbound.Adapter
	bind    *fixedBind
	dev     *device.Device
	network *netstack.Net
	inner   netip.Addr
}

func register(o *outbound.Registry, _ *endpoint.Registry) {
	outbound.Register[awgOptions](o, "xz-awg", func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, opt awgOptions) (adapter.Outbound, error) {
		return newAWG(tag, opt.Profile)
	})
}
func (p profile) outlet(c obj) {
	p.Apps, p.Sites = nil, nil
	c["outbounds"] = append(c["outbounds"].([]obj), obj{"type": "xz-awg", "tag": "proxy", "Profile": p})
}

// IpcSet accepts newline-separated values. Only validated numeric protocol
// fields and canonical keys are rendered. Never forward raw .conf contents.
func newAWG(tag string, p profile) (*awg, error) {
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
	return &awg{Adapter: outbound.NewAdapter("xz-awg", tag, []string{N.NetworkTCP, N.NetworkUDP}, nil), dev: d, bind: b, network: n, inner: inner}, nil
}

func (a *awg) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage == adapter.StartStateInitialize {
		scope.Add(func() error { a.dev.Close(); return nil })
	}
	if stage == adapter.StartStateStart {
		return a.dev.Up()
	}
	return nil
}
func (a *awg) DialContext(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		return a.network.DialContext(ctx, "tcp4", dst.String())
	case N.NetworkUDP:
		return a.network.DialContext(ctx, "udp4", dst.String())
	default:
		return nil, invalid
	}
}
func (a *awg) ListenPacket(ctx context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	return a.network.ListenUDPAddrPort(netip.AddrPortFrom(a.inner, 0))
}
