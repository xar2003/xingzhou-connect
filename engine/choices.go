package main

import (
	"context"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"net"
	"regexp"
	"strings"
	"sync"
)

// Only hit by "by site" processes after all pre-existing rules. Choices
// affect new dials. Existing streams retain their original outbound.
type choices struct {
	outbound.Adapter
	mu           sync.RWMutex
	manager      adapter.OutboundManager
	fallback     string
	hasSecondary bool
	saved        []routeRule
	added        map[string]string
}

func registerChoices(o *outbound.Registry, p profile) {
	saved := make([]routeRule, len(p.Sites))
	for i, r := range p.Sites {
		r.Match = strings.ToLower(r.Match)
		saved[i] = r
	}
	hasSec := p.hasSecondary()
	deps := []string{"proxy", "direct"}
	if hasSec {
		deps = append(deps, "secondary")
	}
	state := &choices{
		Adapter:      outbound.NewAdapter("xz-choices", "choices", []string{N.NetworkTCP, N.NetworkUDP}, deps),
		fallback:     p.Default,
		hasSecondary: hasSec,
		saved:        saved,
		added:        map[string]string{},
	}
	outbound.Register[struct{}](o, "xz-choices", func(ctx context.Context, _ adapter.Router, _ log.ContextLogger, tag string, _ struct{}) (adapter.Outbound, error) {
		if tag != "choices" {
			return nil, invalid
		}
		state.manager = service.FromContext[adapter.OutboundManager](ctx)
		return state, nil
	})
}

var ticket = regexp.MustCompile("^[0-9a-f]{32}$")

func (c *choices) add(line string) (string, string, error) {
	parts := strings.Split(line, " ")
	if len(parts) != 4 || parts[0] != "SITE" || !ticket.MatchString(parts[1]) ||
		(parts[2] != "proxy" && parts[2] != "secondary" && parts[2] != "direct") || len(parts[3]) > 253 || !domain.MatchString(parts[3]) {
		return "", "", invalid
	}
	if parts[2] == "secondary" && !c.hasSecondary {
		return parts[1], "unavailable", nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, r := range c.saved {
		savedMatch := strings.ToLower(r.Match)
		if savedMatch == parts[3] || r.Suffix && strings.HasSuffix(parts[3], "."+savedMatch) {
			return parts[1], "conflict", nil
		}
	}
	if existing, ok := c.added[parts[3]]; ok {
		if existing == parts[2] {
			return parts[1], "", nil
		}
		return parts[1], "conflict", nil
	}
	if len(c.added)+len(c.saved) >= 512 {
		return parts[1], "full", nil
	}
	c.added[parts[3]] = parts[2]
	return parts[1], "", nil
}
func (c *choices) selectTag(ctx context.Context, dst M.Socksaddr) string {
	host := dst.Fqdn
	if meta := adapter.ContextFrom(ctx); meta != nil && meta.Domain != "" {
		host = meta.Domain
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if found := c.added[strings.ToLower(strings.TrimSuffix(host, "."))]; found != "" {
		return found
	}
	return c.fallback
}
func (c *choices) delegate(ctx context.Context, dst M.Socksaddr, network string) (adapter.Outbound, error) {
	tag := c.selectTag(ctx, dst)
	if tag == "proxy" && flavor == "tcp" && N.NetworkName(network) != N.NetworkTCP {
		return nil, invalid
	}
	selected, ok := c.manager.Outbound(tag)
	if !ok {
		return nil, invalid
	}
	return selected, nil
}
func (c *choices) DialContext(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	next, e := c.delegate(ctx, dst, network)
	if e != nil {
		return nil, e
	}
	return next.DialContext(ctx, network, dst)
}
func (c *choices) ListenPacket(ctx context.Context, dst M.Socksaddr) (net.PacketConn, error) {
	next, e := c.delegate(ctx, dst, "udp")
	if e != nil {
		return nil, e
	}
	return next.ListenPacket(ctx, dst)
}
