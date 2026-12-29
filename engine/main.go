package main

import (
	"bufio"
	"context"

	"fmt"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/adapter/service"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/dns/transport/local"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing-box/protocol/tun"
	"github.com/sagernet/sing/common/json"
	singservice "github.com/sagernet/sing/service"

	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"
)

var (
	privateV4CIDRs    = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"}
	nonUnicastV4CIDRs = []string{"127.0.0.0/8", "224.0.0.0/4", "255.0.0.0/8", "172.31.254.0/30"}
	tunExcludeCIDRs   = []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "255.0.0.0/8", "fe80::/10", "fc00::/7", "ff00::/8", "::1/128"}
)

var (
	healthSteadyInterval = 30 * time.Second
	healthRetryInterval  = 5 * time.Second
	// subDialTCP is overridden solely in loopback unit tests.
	subDialTCP func(ctx context.Context, addr string) (net.Conn, error)
)

type engineBox struct {
	*box.Box
	dnsRouter  adapter.DNSRouter
	privateDNS adapter.DNSTransport
	serverHost netip.Addr
	tracker    *connTrackerManager
}

func (p profile) config(tunEnabled bool) obj {
	directOut := obj{"type": "direct", "tag": "direct", "bind_interface": p.Uplink}
	lanDirectOut := obj{"type": "direct", "tag": "lan-direct"}
	resolver := obj{"type": "tcp", "tag": "private-dns", "server": p.DNS, "server_port": 53, "detour": "proxy"}
	if p.Mode == "tcp" || p.Mode == "tls" {
		resolver = obj{"type": "tls", "tag": "private-dns", "server": "1.1.1.1", "server_port": 853, "detour": "proxy", "tls": obj{"enabled": true, "server_name": "one.one.one.one"}}
	}
	useDirectDNS := p.DirectDNS != "" && p.Uplink != ""
	dnsServers := []obj{resolver, {"type": "local", "tag": "lan-dns"}}
	if useDirectDNS {
		dnsServers = append(dnsServers, obj{
			"type":        "udp",
			"tag":         "direct-dns",
			"server":      p.DirectDNS,
			"server_port": 53,
			"detour":      "direct",
		})
	}
	config := obj{
		"log": obj{"disabled": true},
		"dns": obj{
			"servers": dnsServers,
			"rules":   p.dnsRules(useDirectDNS),
			"final":   "private-dns", "strategy": "ipv4_only", "reverse_mapping": true,
		},
		"outbounds": []obj{directOut, lanDirectOut},
		"route": obj{"rules": p.routes(), "final": p.Default, "auto_detect_interface": false,
			"find_process": len(p.Apps) > 0, "default_domain_resolver": "private-dns"},
	}
	if tunEnabled {
		config["inbounds"] = []obj{{"type": "tun", "tag": "desktop", "interface_name": "XingzhouConnect",
			"address": []string{"172.31.254.1/30", "fd78:7a63:6578::1/64"}, "mtu": p.tunMTU(), "auto_route": true, "strict_route": true,
			"route_exclude_address": tunExcludeCIDRs, "dns_mode": "hijack", "udp_timeout": "60s", "stack": "mixed"}}
	}
	p.outlet(config)
	// Pin all physical sockets to the address confirmed in the adapter picker.
	// The userspace AWG socket performs the same check in fixedBind.
	if p.Source != "" {
		for _, out := range config["outbounds"].([]obj) {
			if _, physical := out["bind_interface"]; physical {
				out["inet4_bind_address"] = p.Source
			}
		}
	}
	config["outbounds"] = append(config["outbounds"].([]obj), obj{"type": "xz-choices", "tag": "choices"})
	return config
}

func dnsUsesRuleSet(dnsOpt *option.DNSOptions, tag string) bool {
	if dnsOpt == nil {
		return false
	}
	for _, r := range dnsOpt.Rules {
		if r.Type == C.RuleTypeDefault && slices.Contains(r.DefaultOptions.RuleSet, tag) {
			return true
		}
	}
	return false
}

func create(ctx context.Context, p profile, tunEnabled bool) (*engineBox, error) {
	return createConfigured(ctx, p, p.config(tunEnabled))
}

func createConfigured(ctx context.Context, p profile, config obj) (*engineBox, error) {
	i, o, e := inbound.NewRegistry(), outbound.NewRegistry(), endpoint.NewRegistry()
	tun.RegisterInbound(i)
	direct.RegisterOutbound(o)
	register(o, e)
	registerChoices(o, p)
	d := dns.NewTransportRegistry()
	transport.RegisterUDP(d)
	transport.RegisterTCP(d)
	transport.RegisterTLS(d)
	local.RegisterTransport(d)
	ctx = box.Context(ctx, i, o, e, d, service.NewRegistry(), certificate.NewRegistry())
	raw, err := json.Marshal(config)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	opt, err := json.UnmarshalExtendedContext[option.Options](ctx, raw)
	if err != nil {
		return nil, err
	}
	if dnsUsesRuleSet(opt.DNS, geositeCNTag) && opt.Route != nil {
		rs, err := loadGeositeCNRuleSet()
		if err != nil {
			return nil, err
		}
		opt.Route.RuleSet = append(opt.Route.RuleSet, rs)
	}
	b, err := box.New(box.Options{Context: ctx, Options: opt})
	if err != nil {
		return nil, err
	}
	tracker := newConnTrackerManager()
	b.Router().AppendTracker(tracker)
	dnsRouter := singservice.FromContext[adapter.DNSRouter](ctx)
	var privateDNS adapter.DNSTransport
	if transports := singservice.FromContext[adapter.DNSTransportManager](ctx); transports != nil {
		privateDNS, _ = transports.Transport("private-dns")
	}
	serverHost, _ := netip.ParseAddr(p.Host)
	return &engineBox{Box: b, dnsRouter: dnsRouter, privateDNS: privateDNS, serverHost: serverHost, tracker: tracker}, nil
}

func manage(mode string, r io.Reader, w io.Writer) error {
	if mode != "check" && mode != "run" && mode != "probe" && mode != "trial" {
		return invalid
	}
	reader := bufio.NewReaderSize(r, maxConfig+1)
	line, err := reader.ReadSlice('\n')
	if err != nil || len(line) > maxConfig {
		return invalid
	}
	p, err := readProfile(line)
	clear(line)
	if err != nil {
		return invalid
	}
	if mode != "check" {
		if err = p.verifyUplink(); err != nil {
			return invalid
		}
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	if mode == "trial" && !p.lanOnly() {
		return invalid
	}
	b, err := create(ctx, p, mode == "check" || mode == "run")
	if err != nil {
		return err
	}
	defer b.Close()
	if mode == "check" {
		_, err = fmt.Fprintln(w, "CHECKED", flavor)
		return err
	}
	if err = b.Start(); err != nil {
		return err
	}
	if mode == "trial" {
		if err = trialExchange(ctx, b, w); err != nil {
			return err
		}
		res := probe(ctx, b, w)
		_, err = fmt.Fprintln(w, "EGRESS", trialState(res.state))
		return err
	}
	if mode == "probe" {
		res := probe(ctx, b, nil)
		_, err = fmt.Fprintln(w, res.state, flavor, res.ms)
		return err
	}
	var tlsSrc tlsTelemetrySource
	if out, ok := b.Outbound().Outbound("proxy"); ok {
		if src, ok := out.(tlsTelemetrySource); ok {
			tlsSrc = src
		}
	}
	startTelemetryIPC(ctx, newTelemetryProvider(time.Now(), b.tracker, tlsSrc))
	return controlLoop(ctx, cancel, reader, w, b.Box, func(ctx context.Context) probeResult { return probe(ctx, b, nil) })
}

func controlLoop(ctx context.Context, cancel context.CancelFunc, reader *bufio.Reader, w io.Writer, b *box.Box, check func(context.Context) probeResult) error {
	var err error
	if _, err = fmt.Fprintln(w, "STARTED", flavor); err != nil {
		return err
	}
	var send sync.Mutex
	report := func(args ...any) error {
		send.Lock()
		defer send.Unlock()
		_, e := fmt.Fprintln(w, args...)
		return e
	}
	trigger := make(chan struct{}, 1)
	go func() {
		defer cancel()
		path, found := b.Outbound().Outbound("choices")
		if !found {
			return
		}
		state, yes := path.(*choices)
		if !yes {
			return
		}
		scanner := bufio.NewScanner(reader)
		scanner.Buffer(make([]byte, 512), 512)
		for scanner.Scan() {
			text := scanner.Text()
			if text == "PROBE" {
				select {
				case trigger <- struct{}{}:
				default:
				}
				continue
			}
			ack, rejectReason, e := state.add(text)
			if e != nil {
				return
			}
			if rejectReason != "" {
				if report("REJECTED", ack, rejectReason) != nil {
					return
				}
				continue
			}
			if report("APPLIED", ack) != nil {
				return
			}
		}
	}()
	for ctx.Err() == nil {
		res := check(ctx)
		if ctx.Err() != nil {
			break
		}
		if err = report("HEALTH", flavor, res.state, res.ms); err != nil {
			return err
		}
		wait := healthSteadyInterval
		if res.state != "VERIFIED" {
			wait = healthRetryInterval
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-trigger:
			timer.Stop()
		case <-timer.C:
		}
	}
	return nil
}

func programMain() {
	debug.SetTraceback("none")
	if len(os.Args) == 2 && os.Args[1] == "version" {
		fmt.Println("XINGZHOU", version, flavor)
		return
	}
	if len(os.Args) == 2 && strings.EqualFold(os.Args[1], "fetch-sub") {
		if e := runFetchSub(os.Stdin, os.Stdout); e != nil {
			fmt.Fprintln(os.Stderr, e.Error())
			os.Exit(1)
		}
		return
	}
	if len(os.Args) != 2 {
		os.Exit(2)
	}
	if e := manage(strings.ToLower(os.Args[1]), os.Stdin, os.Stdout); e != nil {
		// Upstream errors may contain the entire key or SSH host line.
		fmt.Fprintln(os.Stderr, "Engine could not validate or start this profile.")
		os.Exit(1)
	}
}
