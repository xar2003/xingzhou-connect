package main

import (
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/xar2003/xingzhou-connect/engine/internal/tdtls"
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
	// Default flags: --wan-dev defaults to "auto", --port defaults to 443.
	defOpts, err := parseTLSInstall([]string{"--host", "198.51.100.15"})
	if err != nil || defOpts.Port != 443 || defOpts.SNI != "www.apple.com" || !defOpts.Reality || defOpts.WanDev != "auto" || defOpts.NodeID != "node-01" {
		t.Fatalf("parseTLSInstall defaults failed: %+v err=%v", defOpts, err)
	}
	// Public and RFC 1918 IPv4 hosts, custom SNI (lowercased), port 443 and 8443, explicit/auto wan-dev.
	for _, validArgs := range [][]string{
		{"--host", "198.51.100.15", "--port", "443", "--sni", "Node-01.Xingzhou.Internal", "--wan-dev", "auto"},
		{"--host", "198.51.100.15", "--port", "8443", "--sni", "edge.example.com", "--wan-dev", "enp1s0"},
		{"--host", "192.168.42.20", "--port", "443", "--wan-dev", "eth0"},
		{"--host", "10.0.0.5", "--port", "443"},
		{"--host", "172.16.0.1", "--port", "8443"},
	} {
		o, err := parseTLSInstall(validArgs)
		if err != nil {
			t.Fatalf("parseTLSInstall valid %v failed: %v", validArgs, err)
		}
		if o.SNI != strings.ToLower(o.SNI) {
			t.Fatalf("SNI not normalized to lowercase: %q", o.SNI)
		}
	}
	u443 := renderTLSUnit(443, "enp1s0")
	if !strings.Contains(u443, "CAP_NET_BIND_SERVICE") || !strings.Contains(u443, "serve-tls --listen :443 --wan-dev enp1s0") {
		t.Fatalf("unexpected 443 unit: %s", u443)
	}
	u8443 := renderTLSUnit(8443, "eth0")
	if strings.Contains(u8443, "CAP_NET_BIND_SERVICE") || !strings.Contains(u8443, "serve-tls --listen :8443 --wan-dev eth0") {
		t.Fatalf("unexpected 8443 unit: %s", u8443)
	}
	// Must never allow port 22, reserved/non-unicast/non-IPv4 hosts, or bad SNI/wan-dev/node-id/label.
	for _, badArgs := range [][]string{
		{"--host", "198.51.100.15", "--port", "22"},
		{"--host", "198.51.100.15", "--port", "0"},
		{"--host", "198.51.100.15", "--port", "65536"},
		{"--host", "127.0.0.1", "--port", "443"},
		{"--host", "169.254.169.254", "--port", "443"},
		{"--host", "0.0.0.0", "--port", "443"},
		{"--host", "0.1.2.3", "--port", "443"},
		{"--host", "224.0.0.1", "--port", "443"},
		{"--host", "240.0.0.1", "--port", "443"},
		{"--host", "1.1.1.1", "--port", "443"},
		{"--host", "10.99.0.2", "--port", "443"},
		{"--host", "::1", "--port", "443"},
		{"--host", "::ffff:198.51.100.15", "--port", "443"},
		{"--host", "198.51.100.15", "--sni", "bad host"},
		{"--host", "198.51.100.15", "--sni", "localhost"},
		{"--host", "198.51.100.15", "--wan-dev", "eth0;id"},
		{"--host", "198.51.100.15", "--wan-dev", "-bad"},
		{"--host", "198.51.100.15", "--wan-dev", ""},
		{"--host", "198.51.100.15", "--node-id", "bad/id"},
		{"--host", "198.51.100.15", "--label", "line1\nline2"},
		{"--host", "198.51.100.15", "extra"},
	} {
		if _, err := parseTLSInstall(badArgs); err == nil {
			t.Fatalf("invalid install-tls args accepted: %v", badArgs)
		}
	}
}

func TestTLSRegistryStateMachineAndLegacyCompat(t *testing.T) {
	u443Hash := digest([]byte(renderTLSUnit(443, "enp1s0")))
	imgV041 := image{"0.4.1", digest([]byte("tls-bin-041"))}
	imgV050 := image{"0.5.0", digest([]byte("tls-bin-050"))}
	imgV051 := image{"0.5.1", digest([]byte("tls-bin-051"))}
	certHash := digest([]byte("cert"))
	keyHash := digest([]byte("key"))
	pskHash := digest([]byte("psk"))
	cliHash := digest([]byte("client-json"))

	// 1. Legacy 0.3.0/0.4.0/0.4.1 managed.json without ClientHash/PreviousUnitHash/PendingUnitHash.
	legacyJSON := `{"Schema":1,"ID":"0123456789abcdef0123456789abcdef","Host":"198.51.100.15","Port":443,"SNI":"node-01.xingzhou.internal","WanDev":"enp1s0","Current":{"Version":"0.4.1","SHA256":"` + imgV041.SHA256 + `"},"Previous":null,"Pending":null,"CertHash":"` + certHash + `","KeyHash":"` + keyHash + `","PSKHash":"` + pskHash + `","UnitHash":"` + u443Hash + `"}`
	legacy, err := parseTLSRegistry([]byte(legacyJSON))
	if err != nil {
		t.Fatalf("legacy tlsRegistry rejected: %v", err)
	}
	if !hexID.MatchString(legacy.stamp()) || legacy.ClientHash != "" || !legacy.acceptsUnitHash(u443Hash) {
		t.Fatalf("unexpected legacy tlsRegistry state: %+v", legacy)
	}
	if legacy.acceptsUnitHash(digest([]byte("tampered"))) {
		t.Fatal("tampered TLS unit hash accepted")
	}

	// 2. Fresh 0.5.0 install with ClientHash -> ack clears ClientHash and changes stamp.
	fresh := legacy
	fresh.Current = imgV050
	fresh.ClientHash = cliHash
	freshJSON, _ := json.Marshal(fresh)
	parsedFresh, err := parseTLSRegistry(freshJSON)
	if err != nil || parsedFresh.ClientHash != cliHash {
		t.Fatalf("fresh tlsRegistry with ClientHash failed: %+v err=%v", parsedFresh, err)
	}
	acked := parsedFresh
	acked.ClientHash = ""
	if acked.stamp() == parsedFresh.stamp() {
		t.Fatal("clearing ClientHash must change stamp")
	}

	// 3. Upgrade 0.4.1 -> 0.5.0: beginUpgrade -> abortPending -> beginUpgrade -> commit.
	if _, err := legacy.commit(); err == nil {
		t.Fatal("commit without pending accepted")
	}
	if _, err := legacy.abortPending(); err == nil {
		t.Fatal("abortPending without pending accepted")
	}
	if _, err := legacy.beginRollback(); err == nil {
		t.Fatal("beginRollback without previous accepted")
	}
	pending, err := legacy.beginUpgrade(imgV050, u443Hash)
	if err != nil || pending.Pending == nil || *pending.Pending != imgV050 || pending.stamp() == legacy.stamp() || len(pending.images()) != 2 {
		t.Fatalf("beginUpgrade failed: %+v err=%v", pending, err)
	}
	pendingJSON, _ := json.Marshal(pending)
	if _, err := parseTLSRegistry(pendingJSON); err != nil {
		t.Fatalf("parse pending tlsRegistry failed: %v", err)
	}
	aborted, err := pending.abortPending()
	if err != nil || aborted.Pending != nil || aborted.Current != imgV041 || aborted.stamp() != legacy.stamp() {
		t.Fatalf("abortPending failed: %+v err=%v", aborted, err)
	}
	upgraded, err := pending.commit()
	if err != nil || upgraded.Current != imgV050 || upgraded.Previous == nil || *upgraded.Previous != imgV041 || upgraded.Pending != nil {
		t.Fatalf("commit failed: %+v err=%v", upgraded, err)
	}
	upgradedJSON, _ := json.Marshal(upgraded)
	if _, err := parseTLSRegistry(upgradedJSON); err != nil {
		t.Fatalf("parse upgraded tlsRegistry failed: %v", err)
	}

	// 4. Rollback 0.5.0 -> 0.4.1 -> re-upgrade to 0.5.1.
	rbPending, err := upgraded.beginRollback()
	if err != nil || rbPending.Pending == nil || *rbPending.Pending != imgV041 || len(rbPending.images()) != 2 {
		t.Fatalf("beginRollback failed: %+v err=%v", rbPending, err)
	}
	rbPendingJSON, _ := json.Marshal(rbPending)
	if _, err := parseTLSRegistry(rbPendingJSON); err != nil {
		t.Fatalf("parse rollback-pending tlsRegistry failed: %v", err)
	}
	reverted, err := rbPending.commit()
	if err != nil || reverted.Current != imgV041 || reverted.Previous == nil || *reverted.Previous != imgV050 {
		t.Fatalf("rollback commit failed: %+v err=%v", reverted, err)
	}
	up2Pending, err := reverted.beginUpgrade(imgV051, u443Hash)
	if err != nil || len(up2Pending.images()) != 3 {
		t.Fatalf("second upgrade begin failed: %+v err=%v", up2Pending, err)
	}
	up2, err := up2Pending.commit()
	if err != nil || up2.Current != imgV051 || *up2.Previous != imgV041 {
		t.Fatalf("second upgrade commit failed: %+v err=%v", up2, err)
	}

	// 5. Reject tampered hashes, invalid hosts/ports/wan-dev, unknown fields, orphaned unit hashes.
	badCases := []func(*tlsRegistry){
		func(r *tlsRegistry) { r.UnitHash = digest([]byte("tampered")) },
		func(r *tlsRegistry) { r.CertHash = "bad" },
		func(r *tlsRegistry) { r.KeyHash = "bad" },
		func(r *tlsRegistry) { r.PSKHash = "bad" },
		func(r *tlsRegistry) { r.ClientHash = "bad" },
		func(r *tlsRegistry) { r.WanDev = "auto" },
		func(r *tlsRegistry) { r.Port = 22 },
		func(r *tlsRegistry) { r.Host = "127.0.0.1" },
		func(r *tlsRegistry) { r.Host = "1.1.1.1" },
		func(r *tlsRegistry) { r.PreviousUnitHash = u443Hash }, // Previous is nil
		func(r *tlsRegistry) { r.PendingUnitHash = u443Hash },  // Pending is nil
		func(r *tlsRegistry) { r.Previous = &image{"0.4.1", r.Current.SHA256} },
	}
	for idx, mutate := range badCases {
		r := legacy
		mutate(&r)
		b, _ := json.Marshal(r)
		if _, err := parseTLSRegistry(b); err == nil {
			t.Fatalf("corrupt tlsRegistry case %d accepted: %s", idx, string(b))
		}
	}
	if _, err := parseTLSRegistry([]byte(strings.Replace(legacyJSON, "{", `{"Unknown":1,`, 1))); err == nil {
		t.Fatal("unknown field in tlsRegistry accepted")
	}
	if _, err := parseTLSRegistry([]byte(legacyJSON + "{}")); err == nil {
		t.Fatal("trailing JSON in tlsRegistry accepted")
	}
}

func TestParseTLSChange(t *testing.T) {
	token := newID()
	receipt := digest([]byte("tls-nodes-json"))

	// Bare legacy rollback-tls returns empty expect/receipt cleanly.
	if exp, rec, err := parseTLSChange([]string{"rollback-tls"}); err != nil || exp != "" || rec != "" {
		t.Fatalf("legacy bare rollback-tls failed: exp=%q rec=%q err=%v", exp, rec, err)
	}
	for _, cmd := range []string{"claim-tls", "restart-tls", "upgrade-tls", "rollback-tls", "uninstall-tls"} {
		exp, rec, err := parseTLSChange([]string{cmd, "--expect", token})
		if err != nil || exp != token || rec != "" {
			t.Fatalf("%s failed: exp=%q rec=%q err=%v", cmd, exp, rec, err)
		}
	}
	if exp, rec, err := parseTLSChange([]string{"ack-tls", "--expect", token, "--receipt", receipt}); err != nil || exp != token || rec != receipt {
		t.Fatalf("ack-tls failed: exp=%q rec=%q err=%v", exp, rec, err)
	}
	for _, bad := range [][]string{
		{},
		{"claim-tls"},
		{"restart-tls"},
		{"upgrade-tls"},
		{"uninstall-tls"},
		{"ack-tls", "--expect", token},
		{"ack-tls", "--expect", token, "--receipt", "not-a-hash"},
		{"ack-tls", "--expect", token, "--receipt", receipt, "extra"},
		{"claim-tls", "--expect", "short"},
		{"claim-tls", "--expect", token, "--receipt", receipt},
		{"rollback-tls", "extra"},
		{"rollback-tls", "--expect", "bad"},
		{"rollback-tls", "--expect", token, "extra"},
		{"status-tls", "--expect", token},
		{"install-tls", "--expect", token},
	} {
		if _, _, err := parseTLSChange(bad); err == nil {
			t.Fatalf("invalid parseTLSChange input accepted: %v", bad)
		}
	}
}

func TestTLSProcessRestrictions(t *testing.T) {
	statusWithCap := func(uid, capEff, nnp string) []byte {
		return []byte("Name:\txz-server\nUid:\t" + uid + "\t" + uid + "\t" + uid + "\t" + uid + "\nCapEff:\t" + capEff + "\nNoNewPrivs:\t" + nnp + "\n")
	}
	// Port 443 (< 1024): CAP_NET_BIND_SERVICE (0x400) or 0 allowed; any other cap rejected.
	if !restrictedTLSService(statusWithCap("65421", "0000000000000400", "1"), 443) {
		t.Fatal("port 443 with CAP_NET_BIND_SERVICE rejected")
	}
	if !restrictedTLSService(statusWithCap("65421", "0000000000000000", "1"), 443) {
		t.Fatal("port 443 with zero caps rejected")
	}
	for _, bad := range [][]byte{
		statusWithCap("65421", "0000000000000401", "1"),
		statusWithCap("65421", "0000000000000001", "1"),
		statusWithCap("0", "0000000000000400", "1"),
		statusWithCap("65421", "0000000000000400", "0"),
		[]byte("Uid:\t0\t65421\t65421\t65421\nCapEff:\t0000000000000400\nNoNewPrivs:\t1\n"),
		[]byte(""),
	} {
		if restrictedTLSService(bad, 443) {
			t.Fatalf("unsafe port 443 status accepted: %q", string(bad))
		}
	}
	// Port 8443 (>= 1024): strictly zero caps required; CAP_NET_BIND_SERVICE MUST be rejected.
	if !restrictedTLSService(statusWithCap("65421", "0000000000000000", "1"), 8443) {
		t.Fatal("port 8443 with zero caps rejected")
	}
	if restrictedTLSService(statusWithCap("65421", "0000000000000400", "1"), 8443) {
		t.Fatal("port 8443 with CAP_NET_BIND_SERVICE accepted")
	}
	if restrictedTLSService(statusWithCap("65421", "0000000000000000", "1"), 0) {
		t.Fatal("port 0 accepted")
	}
}

func TestCertFingerprintFromPEMMatchesGenerateConfig(t *testing.T) {
	for _, kt := range []string{"ecdsa-p256", "ed25519"} {
		gen, err := tdtls.GenerateConfig(tdtls.GenConfigParams{
			SNI:     "node-01.xingzhou.internal",
			Server:  "198.51.100.15",
			Port:    443,
			KeyType: kt,
		})
		if err != nil {
			t.Fatalf("GenerateConfig(%s): %v", kt, err)
		}
		got, err := certFingerprintFromPEM(gen.CertPEM)
		if err != nil {
			t.Fatalf("certFingerprintFromPEM(%s): %v", kt, err)
		}
		if got != gen.CertSHA256 {
			t.Fatalf("fingerprint mismatch (%s): got=%s want=%s", kt, got, gen.CertSHA256)
		}
	}
	for _, bad := range [][]byte{
		nil,
		[]byte("not pem"),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("abc")}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: nil}),
	} {
		if _, err := certFingerprintFromPEM(bad); err == nil {
			t.Fatalf("invalid PEM accepted: %q", string(bad))
		}
	}
}

func TestParseDefaultRouteDev(t *testing.T) {
	sample := "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n" +
		"lo\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0\n" +
		"eth0\t0000A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n" +
		"ens3\t00000000\t0100A8C0\t0000\t0\t0\t100\t00000000\t0\t0\t0\n" +
		"enp0s3\t00000000\t0100A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n" +
		"eth1\t00000000\t0200A8C0\t0003\t0\t0\t200\t00000000\t0\t0\t0\n"
	if got := parseDefaultRouteDev([]byte(sample)); got != "enp0s3" {
		t.Fatalf("parseDefaultRouteDev=%q want enp0s3", got)
	}
	for _, fallbackCase := range []string{
		"",
		"Iface\tDestination\tGateway\tFlags\n",
		"Iface\tDestination\tGateway\tFlags\nlo\t00000000\t00000000\t0001\n",
		"Iface\tDestination\tGateway\tFlags\neth0\t0000A8C0\t00000000\t0001\n",
		"Iface\tDestination\tGateway\tFlags\neth0\t00000000\t0100A8C0\t0002\n",
	} {
		if got := parseDefaultRouteDev([]byte(fallbackCase)); got != "enp1s0" {
			t.Fatalf("fallback parseDefaultRouteDev(%q)=%q want enp1s0", fallbackCase, got)
		}
	}
}

func TestTLSReportJSONWireSchema(t *testing.T) {
	absentRaw, err := json.Marshal(tlsReport{State: "absent"})
	if err != nil || string(absentRaw) != `{"State":"absent"}` {
		t.Fatalf("unexpected absent tlsReport JSON: %s err=%v", string(absentRaw), err)
	}
	full := tlsReport{
		State:       "ready",
		ID:          "0123456789abcdef0123456789abcdef",
		Stamp:       "fedcba9876543210fedcba9876543210",
		Mode:        "tls",
		Host:        "198.51.100.15",
		Version:     "0.5.0",
		SHA256:      digest([]byte("cur")),
		SNI:         "node-01.xingzhou.internal",
		CertSHA256:  strings.ToUpper(digest([]byte("cert"))),
		WanDev:      "enp1s0",
		Port:        443,
		PID:         4242,
		Active:      true,
		Enabled:     true,
		CanClaim:    true,
		BbrEnabled:  true,
	}
	raw, err := json.Marshal(full)
	if err != nil {
		t.Fatalf("marshal full tlsReport: %v", err)
	}
	for _, field := range []string{
		`"State":"ready"`, `"Mode":"tls"`, `"SNI":"node-01.xingzhou.internal"`,
		`"CertSHA256":"`, `"WanDev":"enp1s0"`, `"CanClaim":true`, `"BbrEnabled":true`,
	} {
		if !strings.Contains(string(raw), field) {
			t.Fatalf("tlsReport JSON missing %s: %s", field, string(raw))
		}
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
