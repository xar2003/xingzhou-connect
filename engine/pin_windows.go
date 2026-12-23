//go:build xz_awg || xz_test

package main

import (
	"errors"
	"math/bits"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/windows"
)

func pin(lc *net.ListenConfig, local netip.Addr, index int) error {
	if local == localIP && index == 0 {
		return nil
	}
	if index <= 0 || local.IsLoopback() {
		return errors.New("interface")
	}
	adapter, e := net.InterfaceByIndex(index)
	if e != nil || adapter.Flags&net.FlagUp == 0 || adapter.Flags&net.FlagLoopback != 0 {
		return errors.New("uplink")
	}
	addresses, e := adapter.Addrs()
	if e != nil {
		return e
	}
	match := false
	for _, a := range addresses {
		p, e := netip.ParsePrefix(a.String())
		if e == nil && p.Addr().Unmap() == local {
			match = true
		}
	}
	if !match {
		return errors.New("uplink changed")
	}
	lc.Control = func(_, _ string, c syscall.RawConn) error {
		var err error
		e := c.Control(func(fd uintptr) {
			// IP_UNICAST_IF takes the IPv4 index in network byte order.
			err = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, 31, int(bits.ReverseBytes32(uint32(index))))
		})
		if e != nil {
			return e
		}
		return err
	}
	return nil
}
