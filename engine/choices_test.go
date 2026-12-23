package main

import (
	"context"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	"testing"
)

func TestLiveChoices(t *testing.T) {
	state := &choices{fallback: "proxy", saved: []routeRule{{"example.com", "deny", true}}, added: map[string]string{}}
	id := "0123456789abcdef0123456789abcdef"
	cmd := "SITE " + id + " direct "
	target := M.ParseSocksaddr("192.0.2.101:443")
	ctx := adapter.WithContext(context.Background(), &adapter.InboundContext{Domain: "WWW.EXAMPLE.ORG."})
	if state.selectTag(ctx, target) != "proxy" {
		t.Fatal("wrong default")
	}
	if ack, e := state.add(cmd + "www.example.org"); e != nil || ack != id {
		t.Fatal("update not acknowledged")
	}
	if state.selectTag(ctx, target) != "direct" || state.selectTag(context.Background(), target) != "proxy" {
		t.Fatal("site scope")
	}
	for _, bad := range []string{"x.example.com", "example.com", "www.example.org", "https://a.example.org", "example.org\nSTOP"} {
		if _, e := state.add(cmd + bad); e == nil {
			t.Fatal("overlap accepted")
		}
	}
}
