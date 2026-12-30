package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/buf"
	singbufio "github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
	"github.com/xar2003/xingzhou-connect/engine/internal/tdtls"
	"golang.org/x/crypto/ssh"
	"io"
	"net"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func labOK(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}

func TestRouteOrder(t *testing.T) {
	p := profile{Mode: flavor, Default: "proxy", Apps: []routeRule{{"direct.exe", "direct", false}, {"blocked.exe", "deny", false}, {"browser.exe", "web", false}},
		Sites: []routeRule{{"example.com", "direct", true}, {"private.example.com", "proxy", false}}}
	r := p.routes()
	if r[0]["ip_version"] != 6 || r[0]["action"] != "reject" {
		t.Fatalf("rule[0] must reject IPv6 first: %#v", r[0])
	}
	if r[1]["port"] != 53 || r[1]["action"] != "hijack-dns" {
		t.Fatalf("rule[1] must hijack DNS: %#v", r[1])
	}
	if r[2]["action"] != "reject" || !slices.Equal(r[2]["ip_cidr"].([]string), nonUnicastV4CIDRs) {
		t.Fatalf("rule[2] must reject non-unicast IPv4: %#v", r[2])
	}
	if r[3]["action"] != "route" || r[3]["outbound"] != "lan-direct" || !slices.Equal(r[3]["ip_cidr"].([]string), privateV4CIDRs) {
		t.Fatalf("rule[3] must route private IPv4 via lan-direct: %#v", r[3])
	}
	if r[4]["outbound"] != "direct" || r[5]["action"] != "reject" || r[6]["action"] != "sniff" {
		t.Fatalf("unexpected app rule order: %#v", r[4:7])
	}
	if flavor == "tcp" {
		// private.example.com (proxy) rejects UDP before routing TCP to proxy
		if r[7]["action"] != "reject" || r[7]["network"] != "udp" || r[8]["outbound"] != "proxy" || r[9]["outbound"] != "direct" {
			t.Fatalf("tcp site rule order: %#v", r[7:])
		}
		if r[len(r)-1]["action"] != "reject" || r[len(r)-1]["network"] != "udp" {
			t.Fatal("udp fail closed")
		}
	} else {
		if r[7]["outbound"] != "proxy" || r[8]["outbound"] != "direct" {
			t.Fatalf("site rule order: %#v", r[7:])
		}
	}
}

func TestTCPModeDirectDefaultRejectsProxyUDPOnly(t *testing.T) {
	if flavor != "tcp" {
		return
	}
	p := profile{
		Mode:    "tcp",
		Default: "direct",
		Apps: []routeRule{
			{"proxied.exe", "proxy", false},
			{"direct.exe", "direct", false},
			{"browser.exe", "web", false},
		},
		Sites: []routeRule{
			{"tunnel.example.org", "proxy", false},
			{"local.example.org", "direct", true},
		},
	}
	r := p.routes()
	// proxied.exe must have a UDP reject rule immediately before its proxy route rule.
	if r[4]["action"] != "reject" || r[4]["network"] != "udp" || r[5]["outbound"] != "proxy" {
		t.Fatalf("expected UDP reject before proxy app rule: %#v %#v", r[4], r[5])
	}
	// direct.exe must NOT have a UDP reject rule.
	if r[6]["outbound"] != "direct" || r[6]["network"] != nil {
		t.Fatalf("direct app must keep UDP: %#v", r[6])
	}
	// tunnel.example.org (proxy site) must reject UDP before routing TCP to proxy.
	if r[7]["action"] != "sniff" || r[8]["action"] != "reject" || r[8]["network"] != "udp" || r[9]["outbound"] != "proxy" {
		t.Fatalf("proxy site must reject UDP: %#v", r[7:10])
	}
	// local.example.org (direct site) must keep UDP.
	if r[10]["outbound"] != "direct" || r[10]["network"] != nil {
		t.Fatalf("direct site must keep UDP: %#v", r[10])
	}
	// Default=direct must NOT append a blanket UDP reject rule at the end.
	last := r[len(r)-1]
	if last["action"] == "reject" && last["network"] == "udp" {
		t.Fatalf("blanket UDP reject must not exist when default=direct: %#v", last)
	}
}

func TestBadFrames(t *testing.T) {
	for _, v := range []string{"", "{}", "{\"mode\":\"wg\",\"PostUp\":\"run\"}", "{} {}", string(bytes.Repeat([]byte{'x'}, maxConfig+1))} {
		if _, e := readProfile([]byte(v)); e == nil {
			t.Fatal("bad data accepted")
		}
	}
}

func TestAdapterSelection(t *testing.T) {
	p := profile{Mode: flavor, Default: "proxy", Source: "192.0.2.27", Uplink: "fixture", DNS: "1.1.1.1", MTU: 1320}
	active := p.config(true)
	bound := 0
	foundLanDirect := false
	for _, target := range active["outbounds"].([]obj) {
		if target["tag"] == "lan-direct" {
			foundLanDirect = true
			if target["type"] != "direct" || target["bind_interface"] != nil || target["inet4_bind_address"] != nil {
				t.Fatalf("lan-direct must be unpinned direct outbound: %#v", target)
			}
		}
		if target["bind_interface"] != nil {
			bound++
			if target["bind_interface"] != p.Uplink || target["inet4_bind_address"] != p.Source {
				t.Fatal("lost explicit outbound source")
			}
		}
	}
	if !foundLanDirect {
		t.Fatal("missing lan-direct outbound")
	}
	if bound == 0 || (flavor != "awg" && bound < 2) {
		t.Fatal("missing uplink binding")
	}

	// Verify TUN /64 ULA, route_exclude_address, MTU sync, and UDP timeout.
	inb := active["inbounds"].([]obj)[0]
	addrs := inb["address"].([]string)
	if !slices.Equal(addrs, []string{"172.31.254.1/30", "fd78:7a63:6578::1/64"}) {
		t.Fatalf("unexpected tun address: %#v", addrs)
	}
	if !slices.Equal(inb["route_exclude_address"].([]string), tunExcludeCIDRs) {
		t.Fatalf("unexpected tun exclude CIDRs")
	}
	wantMTU := 1320
	if flavor == "tcp" || flavor == "tls" {
		wantMTU = 1380
	}
	if inb["mtu"] != wantMTU {
		t.Fatalf("tun mtu=%v want=%d", inb["mtu"], wantMTU)
	}
	if inb["udp_timeout"] != "60s" {
		t.Fatalf("unexpected tun udp_timeout=%v", inb["udp_timeout"])
	}

	// Verify R9: route.default_interface must be omitted so lan-direct stays unbound.
	routeCfg := active["route"].(obj)
	if _, hasDefaultIf := routeCfg["default_interface"]; hasDefaultIf {
		t.Fatalf("route.default_interface must not be set: %#v", routeCfg["default_interface"])
	}

	// Verify MTU cap at 1380 when profile MTU is 1420.
	pBig := p
	pBig.MTU = 1420
	if pBig.config(true)["inbounds"].([]obj)[0]["mtu"] != 1380 {
		t.Fatal("tun mtu exceeded 1380")
	}

	// Verify DNS transport & single-label intranet rule.
	dnsCfg := active["dns"].(obj)
	privDNS := dnsCfg["servers"].([]obj)[0]
	if flavor == "tcp" || flavor == "tls" {
		if privDNS["type"] != "tls" || privDNS["server_port"] != 853 {
			t.Fatalf("unexpected %s private-dns: %#v", flavor, privDNS)
		}
	} else {
		if privDNS["type"] != "tcp" || privDNS["server_port"] != 53 || privDNS["detour"] != "proxy" {
			t.Fatalf("unexpected udp-mode private-dns: %#v", privDNS)
		}
	}
	dnsRules := dnsCfg["rules"].([]obj)
	if len(dnsRules) < 2 || dnsRules[1]["server"] != "lan-dns" || !slices.Equal(dnsRules[1]["domain_regex"].([]string), []string{`^[^.]+\.?$`}) {
		t.Fatalf("missing single-label intranet DNS rule: %#v", dnsRules)
	}

	// Verify SSH hardening in tcp mode.
	if flavor == "tcp" {
		var sshOut obj
		for _, target := range active["outbounds"].([]obj) {
			if target["tag"] == "proxy" {
				sshOut = target
			}
		}
		if sshOut == nil || sshOut["client_version"] != nil || sshOut["tcp_keep_alive"] != "30s" || sshOut["tcp_keep_alive_interval"] != "15s" {
			t.Fatalf("unexpected ssh outbound options: %#v", sshOut)
		}
	}
}

func TestControlLoopCadenceAndProbeCommand(t *testing.T) {
	oldSteady, oldRetry := healthSteadyInterval, healthRetryInterval
	healthSteadyInterval = 250 * time.Millisecond
	healthRetryInterval = 40 * time.Millisecond
	defer func() {
		healthSteadyInterval = oldSteady
		healthRetryInterval = oldRetry
	}()

	p := profile{Mode: flavor, Default: "proxy", DNS: "1.1.1.1"}
	cfg := obj{
		"log":       obj{"disabled": true},
		"dns":       obj{"servers": []obj{{"type": "local", "tag": "lan-dns"}}, "final": "lan-dns"},
		"outbounds": []obj{{"type": "direct", "tag": "direct"}, {"type": "direct", "tag": "proxy"}, {"type": "xz-choices", "tag": "choices"}},
		"route":     obj{"final": "direct"},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	core, err := createConfigured(ctx, p, cfg)
	labOK(t, err)
	defer core.Close()
	labOK(t, core.Start())

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	var calls atomic.Int32
	check := func(_ context.Context) probeResult {
		n := calls.Add(1)
		if n == 1 {
			return probeResult{state: "TCP_FAILED", ms: 120}
		}
		return probeResult{state: "VERIFIED", ms: 45}
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- controlLoop(ctx, cancel, bufio.NewReader(inR), outW, core.Box, check)
		_ = outW.Close()
	}()

	lines := make(chan string, 16)
	go func() {
		sc := bufio.NewScanner(outR)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()

	nextLine := func(timeout time.Duration) string {
		t.Helper()
		select {
		case line, ok := <-lines:
			if !ok {
				t.Fatal("stdout closed unexpectedly")
			}
			return line
		case <-time.After(timeout):
			t.Fatal("timed out waiting for controlLoop output")
			return ""
		}
	}

	if got := nextLine(2 * time.Second); got != "STARTED "+flavor {
		t.Fatalf("got %q want STARTED", got)
	}
	t1 := time.Now()
	if got := nextLine(2 * time.Second); got != fmt.Sprintf("HEALTH %s TCP_FAILED 120", flavor) {
		t.Fatalf("got %q want first HEALTH TCP_FAILED", got)
	}
	// Fast retry after failure should fire well before steady interval (250ms).
	if got := nextLine(2 * time.Second); got != fmt.Sprintf("HEALTH %s VERIFIED 45", flavor) {
		t.Fatalf("got %q want fast-recheck HEALTH VERIFIED", got)
	}
	if elapsed := time.Since(t1); elapsed >= 220*time.Millisecond {
		t.Fatalf("fast recheck too slow: %v", elapsed)
	}

	// Send immediate on-demand PROBE while waiting in steady interval (250ms).
	tProbe := time.Now()
	_, err = io.WriteString(inW, "PROBE\n")
	labOK(t, err)
	if got := nextLine(2 * time.Second); got != fmt.Sprintf("HEALTH %s VERIFIED 45", flavor) {
		t.Fatalf("got %q want on-demand HEALTH VERIFIED", got)
	}
	if elapsed := time.Since(tProbe); elapsed >= 180*time.Millisecond {
		t.Fatalf("on-demand PROBE was not immediate: %v", elapsed)
	}

	// Verify SITE commands still work alongside PROBE, and R8 rejections do not kill the engine.
	id := "0123456789abcdef0123456789abcdef"
	_, err = io.WriteString(inW, "SITE "+id+" direct example.org\n")
	labOK(t, err)
	if got := nextLine(2 * time.Second); got != "APPLIED "+id {
		t.Fatalf("got %q want APPLIED", got)
	}
	// Idempotent re-add -> APPLIED.
	id2 := "1123456789abcdef0123456789abcdef"
	_, err = io.WriteString(inW, "SITE "+id2+" direct example.org\n")
	labOK(t, err)
	if got := nextLine(2 * time.Second); got != "APPLIED "+id2 {
		t.Fatalf("got %q want idempotent APPLIED", got)
	}
	// Opposite via -> REJECTED conflict, engine stays alive!
	id3 := "2123456789abcdef0123456789abcdef"
	_, err = io.WriteString(inW, "SITE "+id3+" proxy example.org\n")
	labOK(t, err)
	if got := nextLine(2 * time.Second); got != "REJECTED "+id3+" conflict" {
		t.Fatalf("got %q want REJECTED conflict", got)
	}
	// Subsequent new SITE after rejection still works!
	id4 := "3123456789abcdef0123456789abcdef"
	_, err = io.WriteString(inW, "SITE "+id4+" proxy another.example.org\n")
	labOK(t, err)
	if got := nextLine(2 * time.Second); got != "APPLIED "+id4 {
		t.Fatalf("got %q want APPLIED after rejection", got)
	}

	_ = inW.Close()
	if err := <-errCh; err != nil {
		t.Fatalf("controlLoop error: %v", err)
	}
}

type stubNetworkManager struct {
	adapter.NetworkManager
	defaultInterface string
}

func (*stubNetworkManager) InterfaceFinder() control.InterfaceFinder { return nil }
func (*stubNetworkManager) AutoDetectInterface() bool                { return false }
func (*stubNetworkManager) AutoRedirectOutputMarkFunc() control.Func { return nil }
func (n *stubNetworkManager) DefaultOptions() adapter.NetworkOptions {
	return adapter.NetworkOptions{BindInterface: n.defaultInterface}
}

// Verify R9: sing-box dialer.NewDefault constructs an genuinely unbound dialer
// for lan-direct while direct explicitly pins to p.Uplink.
func TestLanDirectUnboundAndDirectBound(t *testing.T) {
	p := profile{Mode: flavor, Default: "proxy", Source: "198.51.100.27", Uplink: "fixture-main", DNS: "1.1.1.1", MTU: 1320}
	cfg := p.config(true)
	route := cfg["route"].(obj)
	defIf, _ := route["default_interface"].(string)
	if defIf != "" {
		t.Fatalf("route.default_interface must be empty, got %q", defIf)
	}

	extractBind := func(tag string) string {
		t.Helper()
		var rawOut obj
		for _, o := range cfg["outbounds"].([]obj) {
			if o["tag"] == tag {
				rawOut = o
				break
			}
		}
		if rawOut == nil {
			t.Fatalf("missing outbound %s", tag)
		}
		dMap := obj{}
		for k, v := range rawOut {
			if k != "tag" && k != "type" {
				dMap[k] = v
			}
		}
		b, err := json.Marshal(dMap)
		labOK(t, err)
		var dOpts option.DialerOptions
		labOK(t, json.Unmarshal(b, &dOpts))
		dOpts.UDPFragmentDefault = true
		ctx := service.ContextWith[adapter.NetworkManager](context.Background(), &stubNetworkManager{defaultInterface: defIf})
		d, err := dialer.NewDefault(ctx, dOpts)
		labOK(t, err)
		v := reflect.ValueOf(d).Elem().FieldByName("bindInterface")
		if !v.IsValid() || v.Kind() != reflect.String {
			t.Fatal("sing-box DefaultDialer missing bindInterface field")
		}
		return v.String()
	}

	if got := extractBind("lan-direct"); got != "" {
		t.Fatalf("lan-direct bound to %q, want empty", got)
	}
	if got := extractBind("direct"); got != p.Uplink {
		t.Fatalf("direct bound to %q, want %q", got, p.Uplink)
	}
}

func TestTelemetryTrackerAggregateAndPipeValidation(t *testing.T) {
	tr := newConnTrackerManager()
	c1, c2 := net.Pipe()
	wrapped := tr.RoutedConnection(context.Background(), c1, adapter.InboundContext{
		Inbound:     "desktop",
		Network:     "tcp",
		Domain:      "sensitive.example.internal",
		Destination: M.Socksaddr{Fqdn: "sensitive.example.internal", Port: 443},
		ProcessInfo: &adapter.ConnectionOwner{ProcessPath: `C:\Apps\secret-browser.exe`},
	}, nil, nil)
	go func() {
		_, _ = c2.Write(make([]byte, 120))
		buf := make([]byte, 240)
		_, _ = io.ReadFull(c2, buf)
	}()
	buf := make([]byte, 120)
	_, err := io.ReadFull(wrapped, buf)
	labOK(t, err)
	_, err = wrapped.Write(make([]byte, 240))
	labOK(t, err)

	prov := newTelemetryProvider(time.Now().Add(-2*time.Second), tr, nil)
	line1, err := prov.snapshotLine()
	labOK(t, err)
	if len(line1) > telemetryMaxPayloadBytes {
		t.Fatalf("snapshot exceeded 60 KiB: %d", len(line1))
	}
	rawStr := string(line1)
	if strings.Contains(rawStr, "sensitive.example.internal") || strings.Contains(rawStr, "secret-browser.exe") || strings.Contains(rawStr, `"connections"`) {
		t.Fatalf("telemetry leaked per-connection metadata: %s", rawStr)
	}
	if strings.Contains(rawStr, `"secondary_tls"`) || strings.Contains(rawStr, `"secondary_health"`) || strings.Contains(rawStr, `"secondary_latency_ms"`) {
		t.Fatalf("single-node telemetry must omit secondary fields: %s", rawStr)
	}
	var snap TelemetrySnapshot
	labOK(t, json.Unmarshal(line1, &snap))
	// In sing-box Router.RoutedConnection, wrapped is the inbound (client/TUN) connection:
	// wrapped.Read reads 120 bytes from client (upload); wrapped.Write writes 240 bytes back to client (download).
	if snap.Schema != telemetrySchema || snap.Mode != flavor || snap.ActiveConns != 1 || snap.ClosedConns != 0 || snap.TotalUpBytes != 120 || snap.TotalDownBytes != 240 {
		t.Fatalf("unexpected active snapshot: %+v", snap)
	}

	// Close connection and verify rate-limit returns cached line within 400ms, then fresh line after.
	_ = wrapped.Close()
	_ = c2.Close()
	cached, err := prov.snapshotLine()
	labOK(t, err)
	if !bytes.Equal(cached, line1) {
		t.Fatal("rate limit did not cache snapshot within 400ms")
	}
	prov.minInterval = 0
	line2, err := prov.snapshotLine()
	labOK(t, err)
	var snap2 TelemetrySnapshot
	labOK(t, json.Unmarshal(line2, &snap2))
	if snap2.ActiveConns != 0 || snap2.ClosedConns != 1 || snap2.TotalUpBytes != 120 || snap2.TotalDownBytes != 240 {
		t.Fatalf("unexpected closed snapshot: %+v", snap2)
	}

	// Verify strict XINGZHOU_TELEM_PIPE validation.
	for _, good := range []string{"XingzhouConnect-Telem-01234567", "XingzhouConnect-Telem-aB_9-xyz1234567890"} {
		if !validTelemetryPipeName(good) {
			t.Fatalf("valid pipe name rejected: %q", good)
		}
	}
	for _, bad := range []string{"", "XingzhouConnect-Telem-short", "XingzhouConnect-Telem-..bad12345", "XingzhouConnect-Telem-a\\b1234567", "OtherPrefix-0123456789", "XingzhouConnect-Telem-" + strings.Repeat("a", 49)} {
		if validTelemetryPipeName(bad) {
			t.Fatalf("invalid pipe name accepted: %q", bad)
		}
	}
}

func TestTrackerCounterDirectionMatchesSingBoxInboundSemantics(t *testing.T) {
	// sing-box Router.RoutedConnection / RoutedPacketConnection wraps the INBOUND
	// (client/TUN) connection, matching sing-box/common/trafficcontrol/tracker.go:
	//   - conn.Read  (client -> proxy) = upload   (TotalUpBytes)
	//   - conn.Write (proxy  -> client) = download (TotalDownBytes)
	tr := newConnTrackerManager()
	inbound, clientPeer := net.Pipe()
	wrapped := tr.RoutedConnection(context.Background(), inbound, adapter.InboundContext{
		Inbound: "desktop",
		Network: "tcp",
	}, nil, nil)

	// Step 1: Client sends 100 bytes (read by router from inbound) -> upload=100, download=0.
	writeUpDone := make(chan error, 1)
	go func() {
		_, err := clientPeer.Write(make([]byte, 100))
		writeUpDone <- err
	}()
	_, err := io.ReadFull(wrapped, make([]byte, 100))
	labOK(t, err)
	labOK(t, <-writeUpDone)

	snap1 := tr.snapshot()
	if snap1.ActiveConns != 1 || snap1.ClosedConns != 0 || snap1.TotalUpBytes != 100 || snap1.TotalDownBytes != 0 {
		t.Fatalf("after 100B inbound read (client upload): got %+v, want Active=1 Closed=0 Up=100 Down=0", snap1)
	}

	// Step 2: Router writes 250 bytes back to client -> download=250, upload stays 100.
	readDownDone := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(clientPeer, make([]byte, 250))
		readDownDone <- err
	}()
	n, err := wrapped.Write(make([]byte, 250))
	labOK(t, err)
	if n != 250 {
		t.Fatalf("short write: %d", n)
	}
	labOK(t, <-readDownDone)

	snap2 := tr.snapshot()
	if snap2.ActiveConns != 1 || snap2.ClosedConns != 0 || snap2.TotalUpBytes != 100 || snap2.TotalDownBytes != 250 {
		t.Fatalf("after 250B inbound write (client download): got %+v, want Active=1 Closed=0 Up=100 Down=250", snap2)
	}

	// Step 3: Close and verify counters persist cleanly in closed totals.
	labOK(t, wrapped.Close())
	_ = clientPeer.Close()

	snap3 := tr.snapshot()
	if snap3.ActiveConns != 0 || snap3.ClosedConns != 1 || snap3.TotalUpBytes != 100 || snap3.TotalDownBytes != 250 {
		t.Fatalf("after close: got %+v, want Active=0 Closed=1 Up=100 Down=250", snap3)
	}

	// Also verify RoutedPacketConnection direction (ReadPacket = client upload, WritePacket = client download).
	trPkt := newConnTrackerManager()
	pcInbound, err := net.ListenPacket("udp4", "127.0.0.1:0")
	labOK(t, err)
	defer pcInbound.Close()
	pcClient, err := net.ListenPacket("udp4", "127.0.0.1:0")
	labOK(t, err)
	defer pcClient.Close()

	wrappedPkt := trPkt.RoutedPacketConnection(context.Background(), singbufio.NewPacketConn(pcInbound), adapter.InboundContext{
		Inbound: "desktop",
		Network: "udp",
	}, nil, nil)
	clientAddr := M.SocksaddrFromNet(pcClient.LocalAddr())
	inboundAddr := pcInbound.LocalAddr()

	// Client uploads 80 bytes -> router calls ReadPacket -> TotalUpBytes=80, TotalDownBytes=0.
	_, err = pcClient.WriteTo(make([]byte, 80), inboundAddr)
	labOK(t, err)
	_ = pcInbound.SetReadDeadline(time.Now().Add(2 * time.Second))
	upBuf := buf.NewSize(256)
	_, err = wrappedPkt.ReadPacket(upBuf)
	labOK(t, err)
	gotUp := upBuf.Len()
	upBuf.Release()
	if gotUp != 80 {
		t.Fatalf("udp up len=%d want 80", gotUp)
	}
	ps1 := trPkt.snapshot()
	if ps1.TotalUpBytes != 80 || ps1.TotalDownBytes != 0 {
		t.Fatalf("packet read (client upload) direction wrong: %+v", ps1)
	}

	// Router writes 190 bytes back to client -> WritePacket -> TotalDownBytes=190, TotalUpBytes stays 80.
	downBuf := buf.NewSize(190)
	_, err = downBuf.Write(make([]byte, 190))
	labOK(t, err)
	labOK(t, wrappedPkt.WritePacket(downBuf, clientAddr))
	bufCli := make([]byte, 256)
	_ = pcClient.SetReadDeadline(time.Now().Add(2 * time.Second))
	gotDown, _, err := pcClient.ReadFrom(bufCli)
	labOK(t, err)
	if gotDown != 190 {
		t.Fatalf("udp down len=%d want 190", gotDown)
	}
	ps2 := trPkt.snapshot()
	if ps2.TotalUpBytes != 80 || ps2.TotalDownBytes != 190 {
		t.Fatalf("packet write (client download) direction wrong: %+v", ps2)
	}
	labOK(t, wrappedPkt.Close())
	ps3 := trPkt.snapshot()
	if ps3.ActiveConns != 0 || ps3.ClosedConns != 1 || ps3.TotalUpBytes != 80 || ps3.TotalDownBytes != 190 {
		t.Fatalf("packet close counters wrong: %+v", ps3)
	}
}

func verifyOffline(t *testing.T, p profile) {
	t.Helper()
	p.Host = "192.0.2.45"
	p.Uplink = ""
	p.Source = ""
	p.Index = 0
	p.Apps = []routeRule{{"browser.exe", "web", false}, {"local.exe", "direct", false}, {"stop.exe", "deny", false}}
	p.Sites = []routeRule{{"example.org", "direct", true}}
	raw, e := json.Marshal(p)
	labOK(t, e)
	var reply bytes.Buffer
	labOK(t, manage("check", bytes.NewReader(append(raw, '\n')), &reply))
	if reply.String() != "CHECKED "+flavor+"\n" {
		t.Fatal("unexpected check output")
	}
	for _, f := range []func(*profile){
		func(q *profile) { q.Port = 0 }, func(q *profile) { q.Host = "127.0.0.1" },
		func(q *profile) { q.Host = "1.2.3.4\n" }, func(q *profile) { q.Mode = "bad" },
		func(q *profile) { q.Sites = []routeRule{{"@.test", "proxy", true}} },
		func(q *profile) { q.Apps = []routeRule{{"app.exe", "allow", false}} },
		func(q *profile) { q.Apps = []routeRule{{"local.exe", "proxy", false}, {"LOCAL.exe", "deny", false}} },
	} {
		q := p
		f(&q)
		if q.validate() == nil {
			t.Fatal("invalid profile accepted")
		}
	}
	if flavor == "awg" {
		// Valid AWG 1.5/2.0 CPS i1-i5 parameters must validate and pass manage("check").
		good := p
		good.Parameters = map[string]string{}
		for k, v := range p.Parameters {
			good.Parameters[k] = v
		}
		good.Parameters["i1"] = "<b 0xc700000001><r 8><t>"
		good.Parameters["i5"] = "<rc 16><rd 8>"
		rawGood, err := json.Marshal(good)
		labOK(t, err)
		var out bytes.Buffer
		labOK(t, manage("check", bytes.NewReader(append(rawGood, '\n')), &out))
		if out.String() != "CHECKED awg\n" {
			t.Fatalf("unexpected awg cps check output: %q", out.String())
		}
		for _, badVal := range []string{"", "   ", "<r 8>\nprivate_key=abc", "<r 8>\x00", "<r 8>\r", "non-ascii-\u00e9", strings.Repeat("a", 1025)} {
			q := p
			q.Parameters = map[string]string{"i1": badVal}
			if q.validate() == nil {
				t.Fatalf("invalid CPS i1 accepted: %q", badVal)
			}
		}
		q := p
		q.Parameters = map[string]string{"i6": "<r 8>"}
		if q.validate() == nil {
			t.Fatal("i6 parameter accepted")
		}
	}
}

// Real protocol, ephemeral identities, loopback sockets and no OS TUN.
func verifyEcho(t *testing.T, p profile, datagram bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	core, e := create(ctx, p, false)
	labOK(t, e)
	defer core.Close()
	labOK(t, core.Start())
	path, ok := core.Outbound().Outbound("proxy")
	if !ok {
		t.Fatal("outbound not registered")
	}
	run := func(netType string, port int) {
		dst := M.ParseSocksaddr(fmt.Sprintf("10.99.0.1:%d", port))
		c, e := path.DialContext(ctx, netType, dst)
		labOK(t, e)
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(7 * time.Second))
		for i := 0; i < 3; i++ {
			data := bytes.Repeat([]byte{byte(i + 1)}, 300+i)
			_, e = c.Write(data)
			labOK(t, e)
			got := make([]byte, len(data))
			_, e = io.ReadFull(c, got)
			labOK(t, e)
			if !bytes.Equal(data, got) {
				t.Fatal("echo mismatch")
			}
		}
		t.Log(flavor, netType, "3 authenticated round trips")
	}
	run("tcp", 7443)
	if datagram {
		run("udp", 7444)
		a := M.ParseSocksaddr("10.99.0.1:7444")
		c, e := path.ListenPacket(ctx, a)
		labOK(t, e)
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(6 * time.Second))
		_, e = c.WriteTo([]byte("echo"), &net.UDPAddr{IP: net.ParseIP("10.99.0.1"), Port: 7444})
		labOK(t, e)
		b := make([]byte, 32)
		n, _, e := c.ReadFrom(b)
		labOK(t, e)
		if string(b[:n]) != "echo" {
			t.Fatal("packet mismatch")
		}
	}
}

func makeFlavorTestProfile(t *testing.T) profile {
	t.Helper()
	p := profile{
		Mode:    flavor,
		Host:    "198.51.100.42",
		Port:    51820,
		DNS:     "1.1.1.1",
		Default: "proxy",
		Uplink:  "Ethernet",
		Source:  "192.0.2.10",
		Index:   1,
	}
	switch flavor {
	case "wg", "awg":
		client, err := ecdh.X25519().GenerateKey(rand.Reader)
		labOK(t, err)
		server, err := ecdh.X25519().GenerateKey(rand.Reader)
		labOK(t, err)
		p.Address = "10.99.0.2"
		p.PrivateKey = base64.StdEncoding.EncodeToString(client.Bytes())
		p.PublicKey = base64.StdEncoding.EncodeToString(server.PublicKey().Bytes())
		p.MTU = 1380
		p.Keepalive = 25
		if flavor == "awg" {
			p.Parameters = map[string]string{"h1": "301", "h2": "302", "h3": "303", "h4": "304", "s1": "8", "s2": "8"}
		}
	case "tcp":
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		labOK(t, err)
		sshPub, err := ssh.NewPublicKey(pub)
		labOK(t, err)
		block, err := ssh.MarshalPrivateKey(priv, "")
		labOK(t, err)
		p.Port = 22
		p.User = "fixture"
		p.HostKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
		p.SSHKey = string(pem.EncodeToMemory(block))
	case "tls":
		p.Port = 443
		p.TlsSni = "node-01.xingzhou.internal"
		p.TlsCertSha256 = strings.Repeat("AB", 32)
		p.TlsPskHex = strings.Repeat("cd", 32)
		p.TlsMinIdle = 0
		p.TlsMaxIdle = 4
		p.TlsIdleTimeoutSec = 90
		p.TlsPaddingMin = 16
		p.TlsPaddingMax = 64
	default:
		t.Fatalf("unexpected flavor %q", flavor)
	}
	return p
}

func resolveDNSRule(t *testing.T, dnsCfg obj, qname string, ruleSets ...adapter.RuleSet) string {
	t.Helper()
	name := strings.ToLower(qname)
	for _, rule := range dnsCfg["rules"].([]obj) {
		if suffixes, ok := rule["domain_suffix"].([]string); ok {
			for _, s := range suffixes {
				s = strings.ToLower(s)
				if name == s || strings.HasSuffix(name, "."+s) {
					return rule["server"].(string)
				}
			}
		}
		if domains, ok := rule["domain"].([]string); ok {
			for _, d := range domains {
				if name == strings.ToLower(d) {
					return rule["server"].(string)
				}
			}
		}
		if patterns, ok := rule["domain_regex"].([]string); ok {
			for _, pat := range patterns {
				if regexp.MustCompile(pat).MatchString(name) {
					return rule["server"].(string)
				}
			}
		}
		if tags, ok := rule["rule_set"].([]string); ok {
			for _, tag := range tags {
				for _, rs := range ruleSets {
					if rs != nil && rs.Name() == tag && rs.Match(&adapter.InboundContext{Domain: name}) {
						return rule["server"].(string)
					}
				}
			}
		}
	}
	return dnsCfg["final"].(string)
}

func TestVersionAndDirectDNSValidation(t *testing.T) {
	if version != "0.9.5" {
		t.Fatalf("version=%q want 0.9.5", version)
	}
	base := makeFlavorTestProfile(t)
	for _, good := range []string{"", "192.168.1.1", "223.5.5.5", "10.0.0.1", "172.30.255.3", "172.30.255.8", "172.31.254.4"} {
		q := base
		q.DirectDNS = good
		if err := q.validate(); err != nil {
			t.Fatalf("valid DirectDNS %q rejected: %v", good, err)
		}
	}
	for _, bad := range []string{
		"127.0.0.1", "127.0.0.53",
		"169.254.1.1", "169.254.169.254",
		"172.31.254.0", "172.31.254.1", "172.31.254.2", "172.31.254.3",
		"172.30.255.4", "172.30.255.5", "172.30.255.6", "172.30.255.7",
		"0.0.0.0", "0.1.2.3",
		"224.0.0.1", "239.255.255.250", "255.255.255.255",
		"invalid", "::1", "2001:4860:4860::8888", "223.5.5.5\n",
	} {
		q := base
		q.DirectDNS = bad
		if q.validate() == nil {
			t.Fatalf("invalid DirectDNS %q accepted", bad)
		}
	}
	raw, err := json.Marshal(struct {
		profile
		DirectDNS string
	}{profile: base, DirectDNS: "223.5.5.5"})
	labOK(t, err)
	decoded, err := readProfile(raw)
	labOK(t, err)
	if decoded.DirectDNS != "223.5.5.5" {
		t.Fatalf("decoded DirectDNS=%q want 223.5.5.5", decoded.DirectDNS)
	}
}

func TestDirectDNSConfigLegacyRegressionAndSingBoxCreate(t *testing.T) {
	base := makeFlavorTestProfile(t)

	// Legacy empty DirectDNS -> exact 2 DNS servers and 2 rules.
	legacy := base
	legacy.DirectDNS = ""
	legacyDNS := legacy.config(false)["dns"].(obj)
	if got := len(legacyDNS["servers"].([]obj)); got != 2 {
		t.Fatalf("legacy servers=%d want 2", got)
	}
	if got := len(legacyDNS["rules"].([]obj)); got != 2 {
		t.Fatalf("legacy rules=%d want 2", got)
	}
	if legacyDNS["final"] != "private-dns" {
		t.Fatalf("legacy final=%v want private-dns", legacyDNS["final"])
	}

	// Non-empty DirectDNS without Uplink -> stays pure legacy (no TUN loop risk).
	noUplink := base
	noUplink.DirectDNS = "192.0.2.53"
	noUplink.Uplink = ""
	noUplinkDNS := noUplink.config(false)["dns"].(obj)
	if got := len(noUplinkDNS["servers"].([]obj)); got != 2 {
		t.Fatalf("no-uplink servers=%d want 2", got)
	}
	if got := len(noUplinkDNS["rules"].([]obj)); got != 2 {
		t.Fatalf("no-uplink rules=%d want 2", got)
	}

	// Real sing-box v1.14.10 box.New check with DirectDNS + Uplink + Source across all wantsDirectDNS triggers.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	for _, tc := range []struct {
		name  string
		setup func(*profile)
	}{
		{"direct_browser", func(p *profile) { p.Apps = []routeRule{{"msedge.exe", "direct", false}} }},
		{"web_browser", func(p *profile) { p.Apps = []routeRule{{"msedge.exe", "web", false}} }},
		{"direct_wechat", func(p *profile) { p.Apps = []routeRule{{"WeChat.exe", "direct", false}} }},
		{"default_direct", func(p *profile) { p.Default = "direct" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			active := base
			active.DirectDNS = "192.0.2.53"
			active.Uplink = "Ethernet"
			active.Source = "192.0.2.10"
			active.Sites = []routeRule{{"example.org", "direct", true}, {"app.example.org", "proxy", false}}
			tc.setup(&active)
			labOK(t, active.validate())
			if !active.wantsDirectDNS(true) {
				t.Fatal("expected wantsDirectDNS=true")
			}

			activeDNS := active.config(false)["dns"].(obj)
			servers := activeDNS["servers"].([]obj)
			if len(servers) != 3 || servers[2]["tag"] != "direct-dns" || servers[2]["server"] != "192.0.2.53" {
				t.Fatalf("unexpected direct-dns server list: %#v", servers)
			}
			if activeDNS["final"] != "private-dns" {
				t.Fatalf("active final=%v want private-dns", activeDNS["final"])
			}

			core, err := create(ctx, active, false)
			labOK(t, err)
			defer core.Close()
			if rs, ok := core.Router().RuleSet(geositeCNTag); !ok || rs == nil {
				t.Fatalf("expected inline %s rule-set mounted in router", geositeCNTag)
			}
		})
	}

	// Pure all-proxy profile (Default=proxy, no direct/web apps, no direct sites) must omit geosite-cn and direct-dns rules.
	pureProxy := base
	pureProxy.DirectDNS = "192.0.2.53"
	pureProxy.Uplink = "Ethernet"
	pureProxy.Source = "192.0.2.10"
	pureProxy.Apps = []routeRule{{"code.exe", "proxy", false}}
	pureProxy.Sites = []routeRule{{"example.org", "proxy", true}}
	labOK(t, pureProxy.validate())
	if pureProxy.wantsDirectDNS(true) {
		t.Fatal("pure proxy profile must have wantsDirectDNS=false")
	}
	pureDNS := pureProxy.config(false)["dns"].(obj)
	for _, r := range pureDNS["rules"].([]obj) {
		if tags, ok := r["rule_set"].([]string); ok && slices.Contains(tags, geositeCNTag) {
			t.Fatalf("pure proxy profile emitted geosite-cn dns rule: %#v", r)
		}
		if r["server"] == "direct-dns" {
			t.Fatalf("pure proxy profile emitted direct-dns rule: %#v", r)
		}
	}
	pureCore, err := create(ctx, pureProxy, false)
	labOK(t, err)
	defer pureCore.Close()
	if _, ok := pureCore.Router().RuleSet(geositeCNTag); ok {
		t.Fatalf("pure proxy profile mounted %s rule-set unexpectedly", geositeCNTag)
	}
}

func TestGeositeCNRuleSetMatching(t *testing.T) {
	rsOpt, err := loadGeositeCNRuleSet()
	labOK(t, err)
	if rsOpt.Type != "inline" || !slices.Equal([]string(rsOpt.Tag), []string{geositeCNTag}) || len(rsOpt.InlineOptions.Rules) == 0 {
		t.Fatalf("unexpected geosite-cn rule-set metadata: type=%q tag=%v rules=%d", rsOpt.Type, rsOpt.Tag, len(rsOpt.InlineOptions.Rules))
	}

	p := makeFlavorTestProfile(t)
	p.DirectDNS = "192.0.2.53"
	p.Uplink = "Ethernet"
	p.Source = "192.0.2.10"
	p.Apps = []routeRule{{"msedge.exe", "direct", false}}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	core, err := create(ctx, p, false)
	labOK(t, err)
	defer core.Close()

	rs, ok := core.Router().RuleSet(geositeCNTag)
	if !ok || rs == nil {
		t.Fatalf("missing %s rule-set from router", geositeCNTag)
	}

	// Verify embedded geosite-cn SRS itself matches domestic cloud/platform domains.
	srsDomains := []string{
		"console.volcengine.com",
		"passport.volcengine.com",
		"res.volccdn.com",
		"res.gcloudcache.com",
		"lf-rc1.yhgfb-cn-static.com",
		"lf3-static.bytednsdoc.com",
		"lf3-cdn-tos.bytegoofy.com",
		"ark.cn-beijing.volces.com",
		"aliyun.com",
		"ecs.console.aliyun.com",
		"cloud.tencent.com",
		"myqcloud.com",
		"huaweicloud.com",
		"feishu.cn",
		"open.feishu.cn",
		"www.12306.cn",
		"kyfw.12306.cn",
		"bilibili.com",
		"www.bilibili.com",
		"hdslb.com",
		"baidu.com",
		"www.baidu.com",
	}
	for _, d := range srsDomains {
		if !rs.Match(&adapter.InboundContext{Domain: d}) {
			t.Errorf("geosite-cn SRS did not match %s", d)
		}
	}
}

func TestDirectDNSRulePrecedence(t *testing.T) {
	base := makeFlavorTestProfile(t)
	base.DirectDNS = "192.0.2.53"
	base.Uplink = "Ethernet"
	base.Source = "192.0.2.10"

	// 1. Site rule specificity + protected AI/Dev + geosite-cn + domestic supplements + final fail-closed.
	p := base
	p.Apps = []routeRule{{"msedge.exe", "direct", false}}
	p.Sites = []routeRule{
		{"example.org", "direct", true},
		{"app.example.org", "proxy", false},
		{"sub.cn", "proxy", true},
		{"console.volcengine.com", "proxy", false},
		{"blocked.example.net", "deny", false},
		{"proxy.example.net", "proxy", true},
		{"direct.example.net", "direct", false},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	core, err := create(ctx, p, false)
	labOK(t, err)
	defer core.Close()
	rs, ok := core.Router().RuleSet(geositeCNTag)
	if !ok || rs == nil {
		t.Fatalf("missing %s rule-set in precedence test", geositeCNTag)
	}

	dnsCfg := p.config(false)["dns"].(obj)
	rules := dnsCfg["rules"].([]obj)
	protectedIdx, geositeIdx, supplementIdx := -1, -1, -1
	lastSiteIdx := -1
	for i, r := range rules {
		if i < 2 {
			continue
		}
		if tags, ok := r["rule_set"].([]string); ok && slices.Contains(tags, geositeCNTag) {
			geositeIdx = i
			continue
		}
		if suffixes, ok := r["domain_suffix"].([]string); ok && r["server"] == "private-dns" && slices.Contains(suffixes, "openai.com") {
			protectedIdx = i
			continue
		}
		if r["server"] == "direct-dns" && geositeIdx >= 0 {
			supplementIdx = i
			continue
		}
		lastSiteIdx = i
	}
	if !(lastSiteIdx < protectedIdx && protectedIdx < geositeIdx && geositeIdx < supplementIdx) {
		t.Fatalf("wrong DNS rule ordering: lastSite=%d protected=%d geosite=%d supplement=%d", lastSiteIdx, protectedIdx, geositeIdx, supplementIdx)
	}

	cases := []struct {
		domain string
		want   string
	}{
		// LAN & single-label
		{"router.local", "lan-dns"},
		{"printer.home.arpa", "lan-dns"},
		{"nas", "lan-dns"},
		{"nas.", "lan-dns"},
		// Explicit user sites win over geosite-cn and defaults
		{"app.example.org", "private-dns"},
		{"other.example.org", "direct-dns"},
		{"direct.example.net", "direct-dns"},
		{"other.example.net", "private-dns"},
		{"api.sub.cn", "private-dns"},
		{"console.volcengine.com", "private-dns"},
		{"passport.volcengine.com", "direct-dns"},
		// Protected AI/Dev/Global domains stay on private-dns even with direct browser
		{"openai.com", "private-dns"},
		{"api.openai.com", "private-dns"},
		{"chatgpt.com", "private-dns"},
		{"claude.ai", "private-dns"},
		{"google.com", "private-dns"},
		{"dl.google.com", "private-dns"},
		{"www.googleapis.com", "private-dns"},
		{"github.com", "private-dns"},
		{"antigravity.google", "private-dns"},
		{"youtube.com", "private-dns"},
		{"rr1.googlevideo.com", "private-dns"},
		{"x.com", "private-dns"},
		{"pbs.twimg.com", "private-dns"},
		{"telegram.org", "private-dns"},
		{"t.me", "private-dns"},
		{"discord.com", "private-dns"},
		{"reddit.com", "private-dns"},
		{"wikipedia.org", "private-dns"},
		{"cursor.sh", "private-dns"},
		{"cursor.com", "private-dns"},
		{"perplexity.ai", "private-dns"},
		{"huggingface.co", "private-dns"},
		{"cloudflare.com", "private-dns"},
		{"vercel.com", "private-dns"},
		{"supabase.com", "private-dns"},
		// Domestic platforms & CDNs route to direct-dns
		{"bilibili.com", "direct-dns"},
		{"www.bilibili.com", "direct-dns"},
		{"i0.hdslb.com", "direct-dns"},
		{"service.cn", "direct-dns"},
		{"res.volccdn.com", "direct-dns"},
		{"res.gcloudcache.com", "direct-dns"},
		{"lf-rc1.yhgfb-cn-static.com", "direct-dns"},
		{"lf3-static.bytednsdoc.com", "direct-dns"},
		{"lf3-cdn-tos.bytegoofy.com", "direct-dns"},
		{"ark.cn-beijing.volces.com", "direct-dns"},
		{"feishu.cn", "direct-dns"},
		{"cloud.tencent.com", "direct-dns"},
		{"huaweicloud.com", "direct-dns"},
		{"www.12306.cn", "direct-dns"},
		// Unknown foreign domain falls through to private-dns (zero leak)
		{"unknown-service.example.com", "private-dns"},
		{"totally-foreign.invalid", "private-dns"},
	}
	for _, tc := range cases {
		if got := resolveDNSRule(t, dnsCfg, tc.domain, rs); got != tc.want {
			t.Errorf("direct-browser %s -> %s, want %s", tc.domain, got, tc.want)
		}
	}
	// Deny site rule must not emit a DNS rule.
	for _, r := range rules {
		for _, k := range []string{"domain", "domain_suffix"} {
			if vals, ok := r[k].([]string); ok && slices.Contains(vals, "blocked.example.net") {
				t.Fatalf("deny site rule leaked into DNS rules: %#v", r)
			}
		}
	}

	// 2. Equal-length exact before wildcard when calling dnsRules directly.
	eq := base
	eq.Sites = []routeRule{
		{"same.example.org", "direct", true},
		{"same.example.org", "proxy", false},
	}
	eqDNS := eq.config(false)["dns"].(obj)
	if got := resolveDNSRule(t, eqDNS, "same.example.org", rs); got != "private-dns" {
		t.Fatalf("exact rule did not beat equal-length suffix rule: got %s", got)
	}
	if got := resolveDNSRule(t, eqDNS, "sub.same.example.org", rs); got != "direct-dns" {
		t.Fatalf("suffix rule did not match subdomain: got %s", got)
	}

	// 3. Explicit user direct override on a protected domain wins.
	ov := base
	ov.Apps = []routeRule{{"chrome.exe", "direct", false}}
	ov.Sites = []routeRule{{"chatgpt.com", "direct", true}}
	ovDNS := ov.config(false)["dns"].(obj)
	if got := resolveDNSRule(t, ovDNS, "chatgpt.com", rs); got != "direct-dns" {
		t.Fatalf("explicit direct override failed: got %s", got)
	}
	if got := resolveDNSRule(t, ovDNS, "openai.com", rs); got != "private-dns" {
		t.Fatalf("unoverridden protected domain leaked: got %s", got)
	}

	// 4. Direct site enables smart direct DNS (geosite-cn + paired CDN seeds) while unknown foreign domains stay private-dns.
	bili := base
	bili.Sites = []routeRule{{"bilibili.com", "direct", true}}
	biliDNS := bili.config(false)["dns"].(obj)
	for _, d := range []string{"bilibili.com", "www.bilibili.com", "hdslb.com", "i0.hdslb.com", "bilivideo.com", "bilivideo.cn", "biliapi.net", "baidu.com"} {
		if got := resolveDNSRule(t, biliDNS, d, rs); got != "direct-dns" {
			t.Errorf("direct-site %s -> %s, want direct-dns", d, got)
		}
	}
	if got := resolveDNSRule(t, biliDNS, "unknown-foreign.example.com", rs); got != "private-dns" {
		t.Errorf("unknown foreign domain leaked to %s", got)
	}

	// 5. Direct desktop app seed (weixin.exe) enables smart direct DNS and keeps unknown foreign domains private-dns.
	wx := base
	wx.Apps = []routeRule{{"weixin.exe", "direct", false}}
	wxDNS := wx.config(false)["dns"].(obj)
	for _, d := range []string{"weixin.qq.com", "wx.qq.com", "wechat.com", "weixin.com", "qpic.cn", "qq.com"} {
		if got := resolveDNSRule(t, wxDNS, d, rs); got != "direct-dns" {
			t.Errorf("weixin seed %s -> %s, want direct-dns", d, got)
		}
	}
	if got := resolveDNSRule(t, wxDNS, "unknown.example.com", rs); got != "private-dns" {
		t.Errorf("unknown domain leaked to %s", got)
	}

	// 6. Pure proxy profile (no direct browser / no direct or web app / no direct site) -> no geosite-cn or direct-dns rule.
	minimal := base
	minimalDNS := minimal.config(false)["dns"].(obj)
	for _, r := range minimalDNS["rules"].([]obj) {
		if r["server"] == "direct-dns" {
			t.Fatalf("unexpected direct-dns rule in minimal proxy profile: %#v", r)
		}
	}

	// 7. Default == "direct" enables geosite-cn and domestic direct seeds while keeping AI/Dev protected.
	dd := base
	dd.Default = "direct"
	ddDNS := dd.config(false)["dns"].(obj)
	if got := resolveDNSRule(t, ddDNS, "bilibili.com", rs); got != "direct-dns" {
		t.Errorf("default=direct bilibili.com -> %s, want direct-dns", got)
	}
	if got := resolveDNSRule(t, ddDNS, "openai.com", rs); got != "private-dns" {
		t.Errorf("default=direct openai.com -> %s, want private-dns", got)
	}
	if got := resolveDNSRule(t, ddDNS, "unknown-foreign.example.com", rs); got != "private-dns" {
		t.Errorf("default=direct unknown-foreign.example.com -> %s, want private-dns", got)
	}
}

func TestRunFetchSub(t *testing.T) {
	if flavor != "tls" {
		var out bytes.Buffer
		err := runFetchSub(strings.NewReader("xingzhou://sub?v=1\n"), &out)
		if err == nil || err.Error() != "SUB_UNSUPPORTED_FLAVOR" {
			t.Fatalf("non-tls runFetchSub err=%v want SUB_UNSUPPORTED_FLAVOR", err)
		}
		return
	}

	// Invalid URI returns sanitized code without echoing input.
	var badOut bytes.Buffer
	if err := runFetchSub(strings.NewReader("xingzhou://sub?v=1&h=127.0.0.1&p=443\n"), &badOut); err == nil || err.Error() != "SUB_INVALID_URI" {
		t.Fatalf("invalid URI err=%v want SUB_INVALID_URI", err)
	}

	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	gen, err := tdtls.GenerateConfig(tdtls.GenConfigParams{
		OutCert: certPath,
		OutKey:  keyPath,
		SNI:     "node-engine.xingzhou.internal",
		Server:  "198.51.100.77",
		Port:    443,
	})
	labOK(t, err)
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	labOK(t, err)
	ownerPSK, err := hex.DecodeString(gen.PSKHex)
	labOK(t, err)
	var memberPSK, subTok [32]byte
	_, err = rand.Read(memberPSK[:])
	labOK(t, err)
	_, err = rand.Read(subTok[:])
	labOK(t, err)

	srv, err := tdtls.NewServer(tdtls.ServerConfig{
		Cert:         cert,
		PSK:          ownerPSK,
		Members:      []tdtls.KeyEntry{{MemberID: "m_0000000000a1", Label: "Engine Test", PSK: memberPSK, SubToken: subTok}},
		MaxSessions:  16,
		IdleTimeout:  30 * time.Second,
		AllowPrivate: true,
		ServerPort:   443,
	})
	labOK(t, err)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	labOK(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
		<-done
	})

	prevDial := subDialTCP
	subDialTCP = func(dctx context.Context, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(dctx, "tcp4", ln.Addr().String())
	}
	t.Cleanup(func() { subDialTCP = prevDial })

	subURI, err := tdtls.BuildSubURI("198.51.100.77", 443, "node-engine.xingzhou.internal", gen.CertSHA256, hex.EncodeToString(subTok[:]), "Engine Test")
	labOK(t, err)
	var out bytes.Buffer
	labOK(t, runFetchSub(strings.NewReader(subURI+"\n"), &out))
	var payload tdtls.SubscriptionPayload
	labOK(t, json.Unmarshal(bytes.TrimSpace(out.Bytes()), &payload))
	if payload.Schema != tdtls.SubSchema || payload.MemberID != "m_0000000000a1" || len(payload.Nodes) != 1 || payload.Nodes[0].PSKHex != hex.EncodeToString(memberPSK[:]) {
		t.Fatalf("unexpected runFetchSub payload: %+v", payload)
	}

	// Wrong cert fingerprint -> SUB_CERT_MISMATCH.
	wrongFPURI, err := tdtls.BuildSubURI("198.51.100.77", 443, "node-engine.xingzhou.internal", strings.Repeat("0A", 32), hex.EncodeToString(subTok[:]), "Engine Test")
	labOK(t, err)
	if err := runFetchSub(strings.NewReader(wrongFPURI+"\n"), &bytes.Buffer{}); err == nil || err.Error() != "SUB_CERT_MISMATCH" {
		t.Fatalf("wrong pin err=%v want SUB_CERT_MISMATCH", err)
	}

	// Wrong token -> SUB_AUTH_OR_REVOKED.
	var badTok [32]byte
	_, err = rand.Read(badTok[:])
	labOK(t, err)
	badTokURI, err := tdtls.BuildSubURI("198.51.100.77", 443, "node-engine.xingzhou.internal", gen.CertSHA256, hex.EncodeToString(badTok[:]), "Engine Test")
	labOK(t, err)
	if err := runFetchSub(strings.NewReader(badTokURI+"\n"), &bytes.Buffer{}); err == nil || err.Error() != "SUB_AUTH_OR_REVOKED" {
		t.Fatalf("bad token err=%v want SUB_AUTH_OR_REVOKED", err)
	}
}

func TestSingleNodeSecondaryFallbackAndPrivateDNSConnectTimeout(t *testing.T) {
	base := makeFlavorTestProfile(t)
	base.DirectDNS = "192.0.2.53"
	base.Uplink = "Ethernet"
	base.Source = "192.0.2.10"
	base.Apps = []routeRule{
		{"claude.exe", "secondary", false},
		{"browser.exe", "web", false},
	}
	base.Sites = []routeRule{
		{"claude.ai", "secondary", true},
		{"bilibili.com", "direct", true},
	}
	labOK(t, base.validate())

	// Non-TLS flavors must reject non-nil Secondary.
	if flavor != "tls" {
		badSec := base
		badSec.Secondary = &secondaryTLSProfile{
			Host:              "198.51.100.99",
			Port:              443,
			TlsSni:            "node-02.xingzhou.internal",
			TlsCertSha256:     strings.Repeat("EF", 32),
			TlsPskHex:         strings.Repeat("12", 32),
			TlsMinIdle:        1,
			TlsMaxIdle:        4,
			TlsIdleTimeoutSec: 90,
			TlsPaddingMin:     16,
			TlsPaddingMax:     64,
		}
		if badSec.validate() == nil {
			t.Fatalf("flavor %s accepted Secondary TLS profile", flavor)
		}
	}

	// Single-node session with saved "secondary" rules must fall back cleanly to "proxy" & "private-dns".
	cfg := base.config(false)
	dnsCfg := cfg["dns"].(obj)
	servers := dnsCfg["servers"].([]obj)
	for _, srv := range servers {
		if srv["tag"] == "secondary-dns" {
			t.Fatalf("single-node config emitted secondary-dns: %#v", srv)
		}
		if srv["tag"] == "private-dns" && (flavor == "tcp" || flavor == "tls") {
			if srv["connect_timeout"] != "4s" {
				t.Fatalf("private-dns missing connect_timeout=4s: %#v", srv)
			}
		}
	}
	for _, out := range cfg["outbounds"].([]obj) {
		if out["tag"] == "secondary" {
			t.Fatalf("single-node config emitted secondary outbound: %#v", out)
		}
	}
	for _, r := range cfg["route"].(obj)["rules"].([]obj) {
		if r["outbound"] == "secondary" {
			t.Fatalf("single-node route leaked outbound=secondary: %#v", r)
		}
	}
	if got := resolveDNSRule(t, dnsCfg, "claude.ai"); got != "private-dns" {
		t.Fatalf("single-node secondary site DNS=%q want private-dns", got)
	}
	if got := resolveDNSRule(t, dnsCfg, "bilibili.com"); got != "direct-dns" {
		t.Fatalf("single-node direct site DNS=%q want direct-dns", got)
	}

	// Verify real sing-box creates cleanly with private-dns connect_timeout and fallen-back secondary rules.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	core, err := create(ctx, base, false)
	labOK(t, err)
	defer core.Close()
	if core.secondaryDNS != nil {
		t.Fatal("single-node engineBox unexpectedly populated secondaryDNS")
	}
}
