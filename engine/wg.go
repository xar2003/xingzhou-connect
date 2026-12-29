//go:build !xz_awg && !xz_tcp && !xz_tls

package main

import (
	"errors"
	"io"

	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/protocol/wireguard"
)

const flavor = "wg"

func runFetchSub(_ io.Reader, _ io.Writer) error {
	return errors.New("SUB_UNSUPPORTED_FLAVOR")
}

func register(_ *outbound.Registry, e *endpoint.Registry) { wireguard.RegisterEndpoint(e) }
func (p profile) outlet(c obj) {
	peer := obj{"address": p.Host, "port": p.Port, "public_key": p.PublicKey,
		"allowed_ips": []string{"0.0.0.0/0"}, "persistent_keepalive_interval": p.Keepalive}
	if p.PresharedKey != "" {
		peer["pre_shared_key"] = p.PresharedKey
	}
	c["outbounds"] = append(c["outbounds"].([]obj), obj{"type": "direct", "tag": "transport", "bind_interface": p.Uplink, "connect_timeout": "8s"})
	c["endpoints"] = []obj{{"type": "wireguard", "tag": "proxy", "system": false, "detour": "transport",
		"mtu": p.MTU, "address": []string{p.Address + "/32"}, "private_key": p.PrivateKey, "peers": []obj{peer}}}
}
