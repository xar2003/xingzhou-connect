package main

import (
	"bufio"
	"context"

	"fmt"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/dns/transport/local"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing-box/protocol/tun"
	"github.com/sagernet/sing/common/json"

	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"sync"
	"time"
)

var localCIDRs = []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32", "fe80::/10", "fc00::/7", "ff00::/8", "::1/128"}

func (p profile) config(tunEnabled bool) obj {
	directOut := obj{"type": "direct", "tag": "direct", "bind_interface": p.Uplink}
	resolver := obj{"type": "udp", "tag": "private-dns", "server": p.DNS, "detour": "proxy"}
	if p.Mode == "tcp" {
		resolver = obj{"type": "tls", "tag": "private-dns", "server": "1.1.1.1", "server_port": 853, "detour": "proxy", "tls": obj{"enabled": true, "server_name": "one.one.one.one"}}
	}
	config := obj{
		"log": obj{"disabled": true},
		"dns": obj{
			"servers": []obj{resolver, {"type": "local", "tag": "lan-dns"}},
			"rules":   []obj{{"domain_suffix": []string{"localhost", "home.arpa", "local", "lan", "in-addr.arpa", "ip6.arpa"}, "action": "route", "server": "lan-dns"}},
			"final":   "private-dns", "strategy": "ipv4_only", "reverse_mapping": true,
		},
		"outbounds": []obj{directOut},
		"route": obj{"rules": p.routes(), "final": p.Default, "auto_detect_interface": false,
			"default_interface": p.Uplink, "find_process": len(p.Apps) > 0, "default_domain_resolver": "private-dns"},
	}
	if tunEnabled {
		config["inbounds"] = []obj{{"type": "tun", "tag": "desktop", "interface_name": "XingzhouConnect",
			"address": []string{"172.31.254.1/30", "fd78:7a63:6578::1/126"}, "mtu": 1380, "auto_route": true, "strict_route": true,
			"route_exclude_address": localCIDRs, "dns_mode": "hijack", "stack": "mixed"}}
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

func create(ctx context.Context, p profile, tunEnabled bool) (*box.Box, error) {
	return createConfigured(ctx, p, p.config(tunEnabled))
}

func createConfigured(ctx context.Context, p profile, config obj) (*box.Box, error) {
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
	return box.New(box.Options{Context: ctx, Options: opt})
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
		_, err = fmt.Fprintln(w, "EGRESS", probe(ctx, b, w))
		return err
	}
	if mode == "probe" {
		_, err = fmt.Fprintln(w, probe(ctx, b, nil), flavor)
		return err
	}
	return controlLoop(ctx, cancel, reader, w, b, func(ctx context.Context) string { return probe(ctx, b, nil) })
}

func controlLoop(ctx context.Context, cancel context.CancelFunc, reader *bufio.Reader, w io.Writer, b *box.Box, check func(context.Context) string) error {
	var err error
	if _, err = fmt.Fprintln(w, "STARTED", flavor); err != nil {
		return err
	}
	var send sync.Mutex
	report := func(flag, s string) error {
		send.Lock()
		defer send.Unlock()
		_, e := fmt.Fprintln(w, flag, s)
		return e
	}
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
			ack, e := state.add(scanner.Text())
			if e != nil || report("APPLIED", ack) != nil {
				return
			}
		}
	}()
	for ctx.Err() == nil {
		status := check(ctx)
		if ctx.Err() != nil {
			break
		}
		if err = report(status, flavor); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
		case <-time.After(2 * time.Minute):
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
	if len(os.Args) != 2 {
		os.Exit(2)
	}
	if e := manage(strings.ToLower(os.Args[1]), os.Stdin, os.Stdout); e != nil {
		// Upstream errors may contain the entire key or SSH host line.
		fmt.Fprintln(os.Stderr, "Engine could not validate or start this profile.")
		os.Exit(1)
	}
}
