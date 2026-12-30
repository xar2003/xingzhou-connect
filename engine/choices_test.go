package main

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	M "github.com/sagernet/sing/common/metadata"
)

func TestLiveChoices(t *testing.T) {
	state := &choices{fallback: "proxy", saved: []routeRule{{"example.com", "deny", true}}, added: map[string]string{}}
	id := "0123456789abcdef0123456789abcdef"
	cmdDirect := "SITE " + id + " direct "
	cmdProxy := "SITE " + id + " proxy "
	target := M.ParseSocksaddr("192.0.2.101:443")
	ctx := adapter.WithContext(context.Background(), &adapter.InboundContext{Domain: "WWW.EXAMPLE.ORG."})
	if state.selectTag(ctx, target) != "proxy" {
		t.Fatal("wrong default")
	}

	// 1. Fresh addition -> APPLIED (rejectReason == "", err == nil).
	if ack, reason, e := state.add(cmdDirect + "www.example.org"); e != nil || reason != "" || ack != id {
		t.Fatalf("update not acknowledged: ack=%q reason=%q err=%v", ack, reason, e)
	}
	if state.selectTag(ctx, target) != "direct" || state.selectTag(context.Background(), target) != "proxy" {
		t.Fatal("site scope")
	}

	// 2. Idempotent re-add with same via -> APPLIED (rejectReason == "", err == nil).
	if ack, reason, e := state.add(cmdDirect + "www.example.org"); e != nil || reason != "" || ack != id {
		t.Fatalf("idempotent re-add failed: ack=%q reason=%q err=%v", ack, reason, e)
	}

	// 3. Re-add same domain with DIFFERENT via -> REJECTED conflict (err == nil, engine stays alive).
	if ack, reason, e := state.add(cmdProxy + "www.example.org"); e != nil || reason != "conflict" || ack != id {
		t.Fatalf("expected conflict on opposite via: ack=%q reason=%q err=%v", ack, reason, e)
	}
	if state.selectTag(ctx, target) != "direct" {
		t.Fatal("conflict overwrote existing choice")
	}

	// 4. Overlap with saved exact or suffix rule -> REJECTED conflict (err == nil).
	for _, overlap := range []string{"x.example.com", "example.com"} {
		if ack, reason, e := state.add(cmdDirect + overlap); e != nil || reason != "conflict" || ack != id {
			t.Fatalf("saved overlap %s: ack=%q reason=%q err=%v", overlap, ack, reason, e)
		}
	}

	// 5. Malformed syntax -> err != nil.
	for _, bad := range []string{"https://a.example.org", "example.org\nSTOP", "BAD"} {
		if _, _, e := state.add(cmdDirect + bad); e == nil {
			t.Fatalf("malformed command accepted: %q", bad)
		}
	}
}

func TestLiveChoicesCapacityFull(t *testing.T) {
	saved := make([]routeRule, 0, 12)
	for i := 0; i < 12; i++ {
		saved = append(saved, routeRule{Match: fmt.Sprintf("saved-%d.example.net", i), Via: "direct"})
	}
	state := &choices{fallback: "proxy", saved: saved, added: map[string]string{}}
	id := "abcdef0123456789abcdef0123456789"

	// Fill to exactly 512 total (12 saved + 500 added).
	for i := 0; i < 500; i++ {
		ack, reason, err := state.add(fmt.Sprintf("SITE %s direct site-%d.example.org", id, i))
		if err != nil || reason != "" || ack != id {
			t.Fatalf("add #%d failed: ack=%q reason=%q err=%v", i, ack, reason, err)
		}
	}

	// Idempotent re-add at full capacity still succeeds!
	if ack, reason, err := state.add("SITE " + id + " direct site-0.example.org"); err != nil || reason != "" || ack != id {
		t.Fatalf("idempotent re-add at capacity failed: ack=%q reason=%q err=%v", ack, reason, err)
	}

	// Opposite via for existing domain at capacity returns conflict, not full.
	if ack, reason, err := state.add("SITE " + id + " proxy site-0.example.org"); err != nil || reason != "conflict" || ack != id {
		t.Fatalf("conflict at capacity failed: ack=%q reason=%q err=%v", ack, reason, err)
	}

	// New domain beyond 512 capacity returns REJECTED full (err == nil).
	if ack, reason, err := state.add("SITE " + id + " direct overflow.example.org"); err != nil || reason != "full" || ack != id {
		t.Fatalf("expected full rejection: ack=%q reason=%q err=%v", ack, reason, err)
	}
}

func TestRegisterChoicesNormalizesSavedCase(t *testing.T) {
	reg := outbound.NewRegistry()
	p := profile{
		Default: "proxy",
		Sites:   []routeRule{{"Example.COM", "deny", true}, {"Exact.Example.ORG", "direct", false}},
	}
	registerChoices(reg, p)
	out, err := reg.CreateOutbound(context.Background(), nil, nil, "choices", "xz-choices", &struct{}{})
	if err != nil {
		t.Fatal(err)
	}
	state := out.(*choices)
	id := "0123456789abcdef0123456789abcdef"
	for _, dup := range []string{"example.com", "sub.example.com", "exact.example.org"} {
		if ack, reason, err := state.add("SITE " + id + " proxy " + dup); err != nil || reason != "conflict" || ack != id {
			t.Fatalf("case-mismatched overlap for %s: ack=%q reason=%q err=%v", dup, ack, reason, err)
		}
	}
	if p.Sites[0].Match != "Example.COM" {
		t.Fatal("registerChoices mutated input slice")
	}
}

func TestLiveChoicesSecondaryAvailableAndUnavailable(t *testing.T) {
	id := "0123456789abcdef0123456789abcdef"

	// 1. Single-node session: secondary is rejected with "unavailable" and NOT listed in Dependencies().
	regSingle := outbound.NewRegistry()
	registerChoices(regSingle, profile{Mode: flavor, Default: "proxy"})
	outSingle, err := regSingle.CreateOutbound(context.Background(), nil, nil, "choices", "xz-choices", &struct{}{})
	if err != nil {
		t.Fatal(err)
	}
	single := outSingle.(*choices)
	if slices.Contains(single.Dependencies(), "secondary") {
		t.Fatalf("single-node choices must not depend on secondary: %v", single.Dependencies())
	}
	if ack, reason, err := single.add("SITE " + id + " secondary sec.example.org"); err != nil || reason != "unavailable" || ack != id {
		t.Fatalf("single-node secondary add: ack=%q reason=%q err=%v, want unavailable", ack, reason, err)
	}

	// 2. Dual-exit TLS session: Dependencies() includes "secondary", SITE secondary succeeds.
	regDual := outbound.NewRegistry()
	registerChoices(regDual, profile{
		Mode:      "tls",
		Default:   "proxy",
		Secondary: &secondaryTLSProfile{Host: "198.51.100.88", Port: 443},
	})
	outDual, err := regDual.CreateOutbound(context.Background(), nil, nil, "choices", "xz-choices", &struct{}{})
	if err != nil {
		t.Fatal(err)
	}
	dual := outDual.(*choices)
	if !slices.Equal(dual.Dependencies(), []string{"proxy", "direct", "secondary"}) {
		t.Fatalf("dual-exit choices deps=%v want [proxy direct secondary]", dual.Dependencies())
	}
	if ack, reason, err := dual.add("SITE " + id + " secondary sec.example.org"); err != nil || reason != "" || ack != id {
		t.Fatalf("dual-exit secondary add failed: ack=%q reason=%q err=%v", ack, reason, err)
	}
	target := M.ParseSocksaddr("192.0.2.101:443")
	ctx := adapter.WithContext(context.Background(), &adapter.InboundContext{Domain: "SEC.EXAMPLE.ORG."})
	if got := dual.selectTag(ctx, target); got != "secondary" {
		t.Fatalf("selectTag=%q want secondary", got)
	}
	// Idempotent re-add succeeds; conflicting via returns "conflict".
	if ack, reason, err := dual.add("SITE " + id + " secondary sec.example.org"); err != nil || reason != "" || ack != id {
		t.Fatalf("dual-exit secondary idempotent add: ack=%q reason=%q err=%v", ack, reason, err)
	}
	if ack, reason, err := dual.add("SITE " + id + " proxy sec.example.org"); err != nil || reason != "conflict" || ack != id {
		t.Fatalf("dual-exit secondary conflict: ack=%q reason=%q err=%v", ack, reason, err)
	}
}
