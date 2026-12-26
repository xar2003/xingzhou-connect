package main

import (
	"encoding/json"
	"strings"
	"testing"
)

const (
	// Verified SHA-256 digests from immutable release templates.
	expectedV01UnitDigest = "e29c4abbd23410b31a70e4805fe8f0fc9dc4e0d708ce86cbc350936fbccecc7a"
	expectedCurUnitDigest = "4132eeeef8d07f06280c22191ce7f5b732d5fa2cb97625718271477200caf257"
)

func testRegistry() registry {
	return registry{
		Schema:     1,
		ID:         newID(),
		Current:    image{"0.3.0-a", digest([]byte("a"))},
		UnitHash:   currentUnitHash(),
		ConfigHash: digest([]byte("config")),
		ClientHash: digest([]byte("handover")),
	}
}

func TestKnownUnitTemplateDigests(t *testing.T) {
	if got := digest([]byte(unitV01)); got != expectedV01UnitDigest {
		t.Fatalf("unitV01 digest=%s want=%s", got, expectedV01UnitDigest)
	}
	if got := digest([]byte(unit)); got != expectedCurUnitDigest {
		t.Fatalf("unit digest=%s want=%s", got, expectedCurUnitDigest)
	}
	if !isKnownUnitHash(expectedV01UnitDigest) || !isKnownUnitHash(expectedCurUnitDigest) {
		t.Fatal("known unit hash rejected")
	}
	if isKnownUnitHash(digest([]byte(strings.Replace(unit, "16384", "32768", 1)))) {
		t.Fatal("tampered unit hash accepted")
	}
}

func TestManagementState(t *testing.T) {
	old := testRegistry()
	a, b := old.Current, image{"0.3.0-b", digest([]byte("b"))}
	if !hexID.MatchString(old.stamp()) {
		t.Fatal("stamp")
	}
	data, _ := json.Marshal(old)
	if _, e := parseRegistry(data); e != nil {
		t.Fatal(e)
	}
	for _, corrupt := range []string{
		string(data) + "{}",
		strings.Replace(string(data), a.SHA256, "../x", 1),
		strings.Replace(string(data), old.ID, "", 1),
		strings.Replace(string(data), old.UnitHash, old.ConfigHash, 1),
		strings.Replace(string(data), "0.3.0-a", "0.1/../../", 1),
		strings.Replace(string(data), "{", "{\"unknown\":1,", 1),
	} {
		if _, err := parseRegistry([]byte(corrupt)); err == nil {
			t.Fatal("corrupt registry accepted")
		}
	}
	if _, e := old.commit(); e == nil {
		t.Fatal("empty pending")
	}
	m, e := old.beginUpgrade(b, currentUnitHash())
	if e != nil || len(m.images()) != 2 || m.stamp() == old.stamp() || m.PendingUnitHash != "" {
		t.Fatalf("pending: %+v err=%v", m, e)
	}
	upgraded, e := m.commit()
	if e != nil || upgraded.Current != b || *upgraded.Previous != a || upgraded.Pending != nil ||
		upgraded.ConfigHash != old.ConfigHash || upgraded.ID != old.ID || upgraded.PreviousUnitHash != "" {
		t.Fatalf("upgrade: %+v err=%v", upgraded, e)
	}
	rbPending, e := upgraded.beginRollback()
	if e != nil || len(rbPending.images()) != 2 {
		t.Fatalf("rollback begin: %+v err=%v", rbPending, e)
	}
	reverted, e := rbPending.commit()
	if e != nil || reverted.Current != a || *reverted.Previous != b || reverted.ClientHash != old.ClientHash {
		t.Fatalf("rollback commit: %+v err=%v", reverted, e)
	}
}

// Verifies R14: legacy 0.1.0-preview.3 (LimitNOFILE=4096) deployments are
// accepted for status/uninstall, upgraded transactionally to 0.3.0
// (LimitNOFILE=16384), rolled back cleanly with prior template restoration,
// re-upgraded, recovered on interruption, while tampered templates are rejected.
func TestLegacyUnitUpgradeRollbackReupgradeAndTamperRejection(t *testing.T) {
	v01Img := image{"0.1.0-preview.3", digest([]byte("legacy-v01-bin"))}
	v03Img := image{"0.3.0", digest([]byte("current-v03-bin"))}
	v031Img := image{"0.3.1", digest([]byte("next-v031-bin"))}

	// 1. Exact wire JSON emitted by 0.1.0-preview.3 (no PreviousUnitHash/PendingUnitHash).
	legacyRaw := `{"Schema":1,"ID":"0123456789abcdef0123456789abcdef","Current":{"Version":"0.1.0-preview.3","SHA256":"` + v01Img.SHA256 + `"},"Previous":null,"Pending":null,"ConfigHash":"` + digest([]byte("cfg")) + `","UnitHash":"` + expectedV01UnitDigest + `","ClientHash":""}`
	legacy, err := parseRegistry([]byte(legacyRaw))
	if err != nil {
		t.Fatalf("legacy 0.1.0-preview.3 registry rejected: %v", err)
	}
	if !legacy.acceptsUnitHash(expectedV01UnitDigest) || legacy.acceptsUnitHash(expectedCurUnitDigest) {
		t.Fatal("steady-state legacy registry must accept only its recorded unit digest")
	}

	// 2. Begin upgrade from 0.1.0-preview.3 -> 0.3.0 (unit upgrades 4096 -> 16384).
	pending, err := legacy.beginUpgrade(v03Img, expectedCurUnitDigest)
	if err != nil {
		t.Fatalf("beginUpgrade: %v", err)
	}
	if pending.UnitHash != expectedV01UnitDigest || pending.PendingUnitHash != expectedCurUnitDigest {
		t.Fatalf("unexpected pending unit hashes: %+v", pending)
	}
	// Persist & re-parse mid-transaction registry.
	pendingJSON, _ := json.Marshal(pending)
	pendingParsed, err := parseRegistry(pendingJSON)
	if err != nil {
		t.Fatalf("parse pending upgrade registry: %v", err)
	}
	// Mid-transaction recovery accepts BOTH old and target known unit hashes, never unknown.
	if !pendingParsed.acceptsUnitHash(expectedV01UnitDigest) || !pendingParsed.acceptsUnitHash(expectedCurUnitDigest) {
		t.Fatal("pending registry did not accept both old and target known unit templates")
	}
	if pendingParsed.acceptsUnitHash(digest([]byte("tampered"))) {
		t.Fatal("pending registry accepted tampered unit hash")
	}

	// 3. Simulated interrupted upgrade -> abortPending restores exact 0.1.0-preview.3 state.
	aborted, err := pendingParsed.abortPending()
	if err != nil {
		t.Fatalf("abortPending: %v", err)
	}
	if aborted.Current != v01Img || aborted.UnitHash != expectedV01UnitDigest || aborted.Pending != nil || aborted.PendingUnitHash != "" {
		t.Fatalf("abortPending corrupted state: %+v", aborted)
	}

	// 4. Commit upgrade -> Current=0.3.0 (16384), Previous=0.1.0-preview.3 (4096).
	upgraded, err := pendingParsed.commit()
	if err != nil {
		t.Fatalf("commit upgrade: %v", err)
	}
	if upgraded.Current != v03Img || upgraded.UnitHash != expectedCurUnitDigest ||
		upgraded.Previous == nil || *upgraded.Previous != v01Img || upgraded.PreviousUnitHash != expectedV01UnitDigest ||
		upgraded.Pending != nil || upgraded.PendingUnitHash != "" {
		t.Fatalf("unexpected committed upgrade: %+v", upgraded)
	}
	upgradedJSON, _ := json.Marshal(upgraded)
	if _, err := parseRegistry(upgradedJSON); err != nil {
		t.Fatalf("parse committed upgrade: %v", err)
	}

	// 5. Rollback from 0.3.0 back to 0.1.0-preview.3 restores unitV01 (4096).
	rbPending, err := upgraded.beginRollback()
	if err != nil || rbPending.PendingUnitHash != expectedV01UnitDigest {
		t.Fatalf("beginRollback: %+v err=%v", rbPending, err)
	}
	rolledBack, err := rbPending.commit()
	if err != nil {
		t.Fatalf("commit rollback: %v", err)
	}
	if rolledBack.Current != v01Img || rolledBack.UnitHash != expectedV01UnitDigest ||
		rolledBack.Previous == nil || *rolledBack.Previous != v03Img || rolledBack.PreviousUnitHash != expectedCurUnitDigest {
		t.Fatalf("unexpected rolled-back state: %+v", rolledBack)
	}
	rolledBackJSON, _ := json.Marshal(rolledBack)
	if _, err := parseRegistry(rolledBackJSON); err != nil {
		t.Fatalf("parse rolled-back state: %v", err)
	}

	// 6. Re-upgrade from rolled-back 0.1.0-preview.3 to 0.3.1 updates unit back to 16384.
	reUpPending, err := rolledBack.beginUpgrade(v031Img, expectedCurUnitDigest)
	if err != nil || reUpPending.PendingUnitHash != expectedCurUnitDigest {
		t.Fatalf("re-upgrade begin: %+v err=%v", reUpPending, err)
	}
	reUpgraded, err := reUpPending.commit()
	if err != nil || reUpgraded.Current != v031Img || reUpgraded.UnitHash != expectedCurUnitDigest || reUpgraded.PreviousUnitHash != expectedV01UnitDigest {
		t.Fatalf("re-upgrade commit: %+v err=%v", reUpgraded, err)
	}

	// 7. Tampered / unknown unit hashes and orphaned unit hash fields MUST be rejected.
	tamperedHash := digest([]byte(strings.Replace(unit, "NoNewPrivileges=yes", "NoNewPrivileges=no", 1)))
	bad1 := legacy
	bad1.UnitHash = tamperedHash
	if b, _ := json.Marshal(bad1); func() error { _, err := parseRegistry(b); return err }() == nil {
		t.Fatal("tampered UnitHash accepted")
	}
	bad2 := legacy
	bad2.PreviousUnitHash = expectedV01UnitDigest // Previous is nil
	if b, _ := json.Marshal(bad2); func() error { _, err := parseRegistry(b); return err }() == nil {
		t.Fatal("orphaned PreviousUnitHash accepted")
	}
	bad3 := upgraded
	bad3.PreviousUnitHash = tamperedHash
	if b, _ := json.Marshal(bad3); func() error { _, err := parseRegistry(b); return err }() == nil {
		t.Fatal("tampered PreviousUnitHash accepted")
	}
	bad4 := pending
	bad4.PendingUnitHash = tamperedHash
	if b, _ := json.Marshal(bad4); func() error { _, err := parseRegistry(b); return err }() == nil {
		t.Fatal("tampered PendingUnitHash accepted")
	}
}

func TestTLSServiceValidationAndUnitRendering(t *testing.T) {
	opts, err := parseTLSInstall([]string{"--host", "198.51.100.15", "--port", "443", "--sni", "node-01.xingzhou.internal", "--wan-dev", "enp1s0"})
	if err != nil || opts.Port != 443 || opts.SNI != "node-01.xingzhou.internal" {
		t.Fatalf("parseTLSInstall valid failed: %+v err=%v", opts, err)
	}
	u443 := renderTLSUnit(443, "enp1s0")
	if !strings.Contains(u443, "CAP_NET_BIND_SERVICE") || !strings.Contains(u443, "serve-tls --listen :443 --wan-dev enp1s0") {
		t.Fatalf("unexpected 443 unit: %s", u443)
	}
	u8443 := renderTLSUnit(8443, "eth0")
	if strings.Contains(u8443, "CAP_NET_BIND_SERVICE") || !strings.Contains(u8443, "serve-tls --listen :8443 --wan-dev eth0") {
		t.Fatalf("unexpected 8443 unit: %s", u8443)
	}
	// Must never allow port 22 or bad host/SNI/wan-dev.
	for _, badArgs := range [][]string{
		{"--host", "198.51.100.15", "--port", "22"},
		{"--host", "127.0.0.1", "--port", "443"},
		{"--host", "198.51.100.15", "--sni", "bad host"},
		{"--host", "198.51.100.15", "--wan-dev", "eth0;id"},
	} {
		if _, err := parseTLSInstall(badArgs); err == nil {
			t.Fatalf("invalid install-tls args accepted: %v", badArgs)
		}
	}
	reg := tlsRegistry{
		Schema:   1,
		ID:       newID(),
		Host:     "198.51.100.15",
		Port:     443,
		SNI:      "node-01.xingzhou.internal",
		WanDev:   "enp1s0",
		Current:  image{"0.3.0", digest([]byte("bin"))},
		CertHash: digest([]byte("cert")),
		KeyHash:  digest([]byte("key")),
		PSKHash:  digest([]byte("psk")),
		UnitHash: digest([]byte(u443)),
	}
	raw, _ := json.Marshal(reg)
	if _, err := parseTLSRegistry(raw); err != nil {
		t.Fatalf("valid tlsRegistry rejected: %v", err)
	}
	reg.UnitHash = digest([]byte("tampered"))
	rawBad, _ := json.Marshal(reg)
	if _, err := parseTLSRegistry(rawBad); err == nil {
		t.Fatal("tampered tlsRegistry accepted")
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
