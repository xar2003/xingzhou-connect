package main

import (
	"context"
	"net/netip"
	"testing"
)

func TestClassifyOuterBlockReportsPortBlockedOnlyWhenOuterPortIsDead(t *testing.T) {
	orig := outerPortCheck
	defer func() { outerPortCheck = orig }()

	host := netip.MustParseAddr("192.0.2.45")
	b := &engineBox{mode: "tls", serverHost: host, serverPort: 443}

	outerPortCheck = func(context.Context, *engineBox, netip.Addr, uint16) bool { return false }
	if got := classifyOuterBlock(context.Background(), b, probeResult{state: "DNS_FAILED", ms: 5000}, host, 443); got.state != "PORT_BLOCKED" || got.ms != 5000 {
		t.Fatalf("dead outer port must report PORT_BLOCKED, got %+v", got)
	}

	outerPortCheck = func(context.Context, *engineBox, netip.Addr, uint16) bool { return true }
	if got := classifyOuterBlock(context.Background(), b, probeResult{state: "DNS_FAILED"}, host, 443); got.state != "DNS_FAILED" {
		t.Fatalf("reachable outer port must keep DNS_FAILED, got %+v", got)
	}

	calls := 0
	outerPortCheck = func(context.Context, *engineBox, netip.Addr, uint16) bool { calls++; return false }
	for _, tc := range []struct {
		name  string
		box   *engineBox
		state string
		port  uint16
	}{
		{"verified untouched", b, "VERIFIED", 443},
		{"tls failure untouched", b, "TLS_FAILED", 443},
		{"wireguard never classified", &engineBox{mode: "wg"}, "DNS_FAILED", 51820},
		{"missing port", b, "DNS_FAILED", 0},
	} {
		if got := classifyOuterBlock(context.Background(), tc.box, probeResult{state: tc.state}, host, tc.port); got.state != tc.state {
			t.Fatalf("%s: got %q", tc.name, got.state)
		}
	}
	if calls != 0 {
		t.Fatalf("outer port probed %d times for non-eligible results", calls)
	}
	if trialState("PORT_BLOCKED") != "TLS_FAILED" {
		t.Fatal("legacy LAN trial must map PORT_BLOCKED to TLS_FAILED")
	}
}
