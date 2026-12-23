package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func testRegistry() registry {
	return registry{Schema: 1, ID: newID(), Current: image{"0.1-a", digest([]byte("a"))},
		UnitHash: digest([]byte(unit)), ConfigHash: digest([]byte("config")), ClientHash: digest([]byte("handover"))}
}
func TestManagementState(t *testing.T) {
	old := testRegistry()
	a, b := old.Current, image{"0.1-b", digest([]byte("b"))}
	if !hexID.MatchString(old.stamp()) {
		t.Fatal("stamp")
	}
	data, _ := json.Marshal(old)
	if _, e := parseRegistry(data); e != nil {
		t.Fatal(e)
	}
	for _, corrupt := range []string{
		string(data) + "{}", strings.Replace(string(data), a.SHA256, "../x", 1), strings.Replace(string(data), old.ID, "", 1),
		strings.Replace(string(data), old.UnitHash, old.ConfigHash, 1),
		strings.Replace(string(data), "0.1-a", "0.1/../../", 1), strings.Replace(string(data), "{", "{\"unknown\":1,", 1),
	} {
		if _, err := parseRegistry([]byte(corrupt)); err == nil {
			t.Fatal("corrupt registry accepted")
		}
	}
	if _, e := old.commit(); e == nil {
		t.Fatal("empty pending")
	}
	m := old
	m.Pending = &b
	if len(m.images()) != 2 || m.stamp() == old.stamp() {
		t.Fatal("pending")
	}
	upgraded, e := m.commit()
	if e != nil || upgraded.Current != b || *upgraded.Previous != a || upgraded.Pending != nil || upgraded.ConfigHash != old.ConfigHash || upgraded.ID != old.ID {
		t.Fatal("upgrade")
	}
	upgraded.Pending = upgraded.Previous
	if len(upgraded.images()) != 2 {
		t.Fatal("rollback list")
	}
	reverted, e := upgraded.commit()
	if e != nil || reverted.Current != a || *reverted.Previous != b || reverted.ClientHash != old.ClientHash {
		t.Fatal("rollback")
	}
}
func TestDeploymentValidation(t *testing.T) {
	for _, line := range []string{
		"--host 192.168.42.20", "--host 192.168.42.20 --lan-source 192.168.42.20",
		"--host 192.168.42.20 --lan-source 1.1.1.1", "--host 192.168.42.20 --lan-source 10.99.0.2",
		"--host 192.0.2.20 --lan-source 192.168.42.12", "--host 192.0.2.20 --port 41000 --port 41001",
		"--host 192.0.2.20 --mode tcp", "--host 192.0.2.20 --mode", "--host 192.0.2.20 --new anything",
	} {
		if _, err := parseTarget(strings.Fields(line)); err == nil {
			t.Fatal(line)
		}
	}
	for _, mode := range []string{"wg", "awg"} {
		target, e := parseTarget([]string{"--mode", mode, "--host", "192.168.42.20", "--lan-source", "192.168.42.21", "--port", "44455"})
		if e != nil {
			t.Fatal(e)
		}
		cfg, cli, e := target.generate()
		if e != nil || cfg.TrialSource != target.Source || cfg.Check() != nil || !strings.Contains(string(cli), "Endpoint = 192.168.42.20:44455") {
			t.Fatal("network scope")
		}
		clear(cli)
	}
	if v, e := parseTarget([]string{"--host", "192.0.2.100"}); e != nil || v.Source.IsValid() {
		t.Fatal("external endpoint")
	}
	token := newID()
	for _, line := range []string{"uninstall", "uninstall --expect 123", "upgrade --expect " + token + " extra", "claim --expect " + token + " --raw", "ack --expect " + token + " --receipt bad", "deploy --expect " + token} {
		if _, _, err := parseChange(strings.Fields(line)); err == nil {
			t.Fatal("unchecked request")
		}
	}
	for _, name := range []string{"uninstall", "upgrade", "rollback", "restart", "claim"} {
		if v, _, err := parseChange([]string{name, "--expect", token}); err != nil || v != token {
			t.Fatal(name)
		}
	}
}
func TestProcessRestrictions(t *testing.T) {
	ok := "Name:\txz-server\nUid:\t65421\t65421\t65421\t65421\nCapEff:\t0000000000000000\nNoNewPrivs:\t1\n"
	if !restrictedService([]byte(ok)) {
		t.Fatal("refused restricted nonroot service")
	}
	for _, bad := range []string{"", strings.ReplaceAll(ok, "65421", "0"), strings.Replace(ok, "65421", "0", 1),
		strings.Replace(ok, "0000", "0002", 1), strings.Replace(ok, "Privs:\t1", "Privs:\t0", 1), strings.Replace(ok, "CapEff", "CapInh", 1)} {
		if restrictedService([]byte(bad)) {
			t.Fatal("accepted unexpected service privileges")
		}
	}
}
