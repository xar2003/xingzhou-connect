//go:build xz_awg || xz_test

package main

import (
	"github.com/xar2003/xingzhou-connect/engine/internal/udpbind"
	"net/netip"
)

var localIP = netip.MustParseAddr("127.0.0.1")

type fixedBind = udpbind.Bind
