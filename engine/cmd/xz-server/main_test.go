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
		if e != nil || o.Mode != mode || o.Port != 44055 {
			t.Fatal("parse")
		}
		dir := t.TempDir()
		path := filepath.Join(dir, "owned")
		tx := new(staged)
		if tx.put(path, strings.NewReader("test"), 0600) != nil || tx.put(path, strings.NewReader("overwrite"), 0600) == nil {
			t.Fatal("overwriting existing setup")
		}
		old, _ := os.ReadFile(path)
		if !bytes.Equal(old, []byte("test")) {
			t.Fatal("changed file")
		}
		tx.rollback()
		entries, _ := os.ReadDir(dir)
		if len(entries) != 0 {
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

func TestGenTLSConfigCommand(t *testing.T) {
	dir := t.TempDir()
	cert := filepath.Join(dir, "cert.pem")
	key := filepath.Join(dir, "key.pem")
	psk := filepath.Join(dir, "psk.hex")
	nodes := filepath.Join(dir, "tls-nodes.json")

	if err := command([]string{
		"gen-tls-config",
		"--out-cert", cert,
		"--out-key", key,
		"--out-psk", psk,
		"--out-client-json", nodes,
		"--sni", "node-01.xingzhou.internal",
		"--server", "198.51.100.42",
		"--port", "443",
	}); err != nil {
		t.Fatalf("gen-tls-config failed: %v", err)
	}
	raw, err := os.ReadFile(nodes)
	if err != nil {
		t.Fatalf("read tls-nodes.json: %v", err)
	}
	if !strings.Contains(string(raw), `"xingzhou-contract/v1"`) || !strings.Contains(string(raw), `"198.51.100.42"`) || !strings.Contains(string(raw), `"1.8.0"`) {
		t.Fatalf("unexpected tls-nodes.json: %s", string(raw))
	}
}

func TestVersionAndTLSCommandDispatch(t *testing.T) {
	if release != "0.9.0" {
		t.Fatalf("release=%q want 0.9.0", release)
	}
	if err := command([]string{"version"}); err != nil {
		t.Fatalf("version command failed: %v", err)
	}
	for _, sub := range []string{
		"status-tls", "plan-tls", "install-tls", "claim-tls", "ack-tls",
		"restart-tls", "upgrade-tls", "rollback-tls", "uninstall-tls", "verify-tls",
		"list-tls-members", "issue-tls-member", "revoke-tls-member", "rotate-tls-member-sub", "prune-tls-member",
	} {
		err := command([]string{sub})
		if err == nil {
			t.Fatalf("%s unexpectedly succeeded without systemd/args", sub)
		}
		if err == usage && !strings.Contains(err.Error(), "status-tls") {
			t.Fatalf("usage missing TLS lifecycle commands: %v", err)
		}
	}
}
