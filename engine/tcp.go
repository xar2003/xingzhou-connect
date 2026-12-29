//go:build xz_tcp && !xz_awg && !xz_tls

package main

import (
	"errors"
	"io"

	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/protocol/ssh"
)

const flavor = "tcp"

func runFetchSub(_ io.Reader, _ io.Writer) error {
	return errors.New("SUB_UNSUPPORTED_FLAVOR")
}

func register(o *outbound.Registry, _ *endpoint.Registry) { ssh.RegisterOutbound(o) }
func (p profile) outlet(c obj) {
	c["outbounds"] = append(c["outbounds"].([]obj), obj{"type": "ssh", "tag": "proxy", "server": p.Host, "server_port": p.Port,
		"user": p.User, "private_key": p.SSHKey, "host_key": []string{p.HostKey}, "host_key_algorithms": []string{"ssh-ed25519"},
		"bind_interface": p.Uplink, "connect_timeout": "8s", "tcp_keep_alive": "30s", "tcp_keep_alive_interval": "15s"})
}
