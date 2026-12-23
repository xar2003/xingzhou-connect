package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	M "github.com/sagernet/sing/common/metadata"
	"io"
	"net"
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
	if r[0]["action"] != "hijack-dns" || r[3]["outbound"] != "direct" || r[4]["action"] != "reject" || r[5]["action"] != "sniff" ||
		r[6]["outbound"] != "proxy" || r[7]["outbound"] != "direct" {
		t.Fatal("rule order")
	}
	if flavor == "tcp" && r[len(r)-1]["action"] != "reject" {
		t.Fatal("udp fail closed")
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
	p := profile{Mode: flavor, Default: "proxy", Source: "192.0.2.27", Uplink: "fixture"}
	active := p.config(true)
	bound := 0
	for _, target := range active["outbounds"].([]obj) {
		if target["bind_interface"] != nil {
			bound++
			if target["bind_interface"] != p.Uplink || target["inet4_bind_address"] != p.Source {
				t.Fatal("lost explicit outbound source")
			}
		}
	}
	if bound == 0 || (flavor != "awg" && bound < 2) {
		t.Fatal("missing uplink binding")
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
