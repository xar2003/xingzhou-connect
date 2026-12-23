package main

import (
	"bytes"
	"encoding/json"
	"github.com/xar2003/xingzhou-connect/engine/internal/gateway"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPlanAndStage(t *testing.T) {
	for _, args := range [][]string{
		{"--mode", "bad", "--host", "192.0.2.11"}, {"--host", "bad;uname"}, {"--host", "192.0.2.3", "--port", "0"},
		{"--host", "192.0.2.3", "--port", "53"}, {"--host", "192.0.2.3", "--port", "65536"},
		{"--host", "192.0.2.3", "--dns", "169.254.169.254"}, {"--host", "192.0.2.3", "--client", "127.0.0.1"},
	} {
		if _, e := parse(args); e == nil {
			t.Fatal("accepted unsafe input")
		}
	}
	for _, mode := range []string{"wg", "awg"} {
		o, e := parse([]string{"--host", "192.0.2.9", "--port", "44055", "--mode", mode})
		if e != nil {
			t.Fatal(e)
		}
		dir := t.TempDir()
		file := func(s string) string { return filepath.Join(dir, s) }
		p := layout{file("service.json"), file("node"), file("service"), file("export.conf")}
		tx := new(staged)
		if e = p.stage(o, strings.NewReader("test"), tx); e != nil {
			t.Fatal(e)
		}
		vals, e := os.ReadFile(p.config)
		if e != nil {
			t.Fatal(e)
		}
		var cfg gateway.Config
		if json.Unmarshal(vals, &cfg) != nil || cfg.Options != o {
			t.Fatal("server config")
		}
		client, _ := os.ReadFile(p.export)
		if !bytes.Contains(client, []byte("Endpoint = 192.0.2.9:44055")) {
			t.Fatal("wrong endpoint")
		}
		if e = p.stage(o, strings.NewReader("overwrite"), new(staged)); e == nil {
			t.Fatal("overwriting existing setup")
		}
		old, _ := os.ReadFile(p.export)
		if !bytes.Equal(client, old) {
			t.Fatal("client changed")
		}
		tx.rollback()
		list, _ := os.ReadDir(dir)
		if len(list) != 0 {
			t.Fatal("rollback incomplete")
		}
	}
}

func TestTrial(t *testing.T) {
	o, e := parse([]string{"--host", "192.168.42.1", "--mode", "wg"})
	if e != nil {
		t.Fatal(e)
	}
	dir := filepath.Join(t.TempDir(), "trial")
	for _, addr := range []string{"1.1.1.1", "127.0.0.1", "192.168.42.1", "10.99.0.2"} {
		if trial(o, netip.MustParseAddr(addr), dir) == nil {
			t.Fatal("unsafe trial source")
		}
	}
	src := netip.MustParseAddr("192.168.42.2")
	if e = trial(o, src, dir); e != nil {
		t.Fatal(e)
	}
	if trial(o, src, dir) == nil {
		t.Fatal("trial overwritten")
	}
	var c gateway.Config
	b, e := os.ReadFile(filepath.Join(dir, "service.json"))
	if e != nil || json.Unmarshal(b, &c) != nil || c.TrialSource != src || c.Check() != nil {
		t.Fatal("trial profile")
	}
}
