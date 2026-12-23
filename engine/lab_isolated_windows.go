//go:build windows && xz_isolated && !xz_portable

package main

import (
	"net"
	"net/netip"
	"strings"
)

const labName = "lan"
const labIf = "XZ-Lab-Only"
const labAddress = "192.0.2.249"

func labSetup(p profile, real bool) (labPlan, error) {
	if !p.lanOnly() || p.Port < 1024 || p.Address != "10.99.0.2" || p.DNS != "1.1.1.1" {
		return labPlan{}, invalid
	}
	all, err := net.Interfaces()
	if err != nil {
		return labPlan{}, err
	}
	source, _ := netip.ParseAddr(p.Source)
	peer, _ := netip.ParseAddr(p.Host)
	area := netip.MustParsePrefix("192.0.2.248/29")
	paired := false
	for _, nic := range all {
		if strings.EqualFold(nic.Name, labIf) && nic.Flags&net.FlagUp != 0 {
			return labPlan{}, invalid
		}
		if nic.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := nic.Addrs()
		if err != nil {
			return labPlan{}, err
		}
		for _, a := range addrs {
			ip, err := netip.ParsePrefix(a.String())
			if err != nil {
				continue
			}
			if ip.Overlaps(area) || ip.Addr() == peer {
				return labPlan{}, invalid
			}
			if nic.Index == p.Index && ip.Addr() == source && ip.Bits() >= 8 && ip.Contains(peer) {
				paired = true
			}
		}
	}
	if !paired {
		return labPlan{}, invalid
	}
	// Start from the configuration without any TUN. An on-link test prefix
	// is sufficient. Never install automatic routes, strict WFP or system DNS.
	cfg := p.config(false)
	// Receive a second DNS control request strictly inside the isolated
	// fixture. It does not create any listener on the host or the LAN.
	route := cfg["route"].(obj)
	route["rules"] = append([]obj{{"ip_cidr": []string{"192.0.2.250/32"}, "network": "udp", "port": 49553, "action": "hijack-dns"}}, route["rules"].([]obj)...)
	cfg["inbounds"] = []obj{{"type": "tun", "tag": "desktop", "interface_name": labIf,
		"address": []string{labAddress + "/29"}, "mtu": 1380, "auto_route": false, "strict_route": false,
		"dns_mode": "disabled", "stack": "mixed"}}
	return labPlan{p: p, config: cfg, close: func() {}}, nil
}
