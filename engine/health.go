package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/netip"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/xar2003/xingzhou-connect/engine/internal/addresses"
)

type healthAttempt func(context.Context, string) string

// Use a second independent name only after failure. LAN qualification always
// exercises both. A failed destination never disconnects an existing tunnel.
func assess(ctx context.Context, try healthAttempt, report io.Writer) string {
	result := "DNS_FAILED"
	for i, host := range []string{"www.microsoft.com", "www.apple.com"} {
		check, cancel := context.WithTimeout(ctx, 5*time.Second)
		r := try(check, host)
		cancel()
		if report != nil {
			fmt.Fprintln(report, "PROBE", i+1, r)
		}
		if r == "VERIFIED" {
			result = r
			if report == nil {
				break
			}
		}
		if result == "DNS_FAILED" && r == "TLS_FAILED" {
			result = r
		}
		if ctx.Err() != nil {
			break
		}
	}
	return result
}

// Query the configured tunnel DNS transport. Never fall back to the system
// resolver and never contact local, special-use or cloud metadata addresses.
func probe(ctx context.Context, b *box.Box, report io.Writer) string {
	out, ok := b.Outbound().Outbound("proxy")
	if !ok {
		return "TLS_FAILED"
	}
	choicesOut, _ := b.Outbound().Outbound("choices")
	resolver, ok := choicesOut.(*choices)
	if !ok || resolver.resolver == nil {
		return "DNS_FAILED"
	}
	return assess(ctx, func(ctx context.Context, host string) string {
		ips, e := resolver.resolver.Lookup(ctx, host, adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv4Only, DisableCache: true})
		if e != nil || len(ips) == 0 {
			return "DNS_FAILED"
		}
		result := "DNS_FAILED"
		for _, ip := range ips {
			if !addresses.Public(ip) {
				continue
			}
			result = "TLS_FAILED"
			dst := M.SocksaddrFromNetIP(netip.AddrPortFrom(ip, 443))
			conn, err := out.DialContext(ctx, "tcp", dst)
			if err != nil {
				if ctx.Err() != nil {
					break
				}
				continue
			}
			sock := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
			err = sock.HandshakeContext(ctx)
			conn.Close()
			if err == nil {
				return "VERIFIED"
			}
			break
		}
		return result
	}, report)
}
