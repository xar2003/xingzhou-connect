//go:build (xz_awg || xz_test) && !windows

package main

import (
	"net"
	"net/netip"
)

// Only the encrypted loopback harness may open this socket outside Windows.
func pin(_ *net.ListenConfig, local netip.Addr, index int) error {
	if local == localIP && index == 0 {
		return nil
	}
	return invalid
}
