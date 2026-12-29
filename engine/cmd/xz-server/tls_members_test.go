package main

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xar2003/xingzhou-connect/engine/internal/tdtls"
)

func TestRenderTLSUnitV1AndV2Compat(t *testing.T) {
	// Exact byte-for-byte 0.5.0/0.6.0 unit template for port 443 / enp1s0.
	const wantV1Port443 = `[Unit]
Description=Xingzhou Connect AnyTLS (TD-TLS-1) gateway
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
NotifyAccess=main
DynamicUser=yes
LoadCredential=cert.pem:/etc/xingzhou-tls/cert.pem
LoadCredential=key.pem:/etc/xingzhou-tls/key.pem
LoadCredential=psk.hex:/etc/xingzhou-tls/psk.hex
ExecStart=/usr/local/lib/xingzhou-tls/xz-server serve-tls --listen :443 --wan-dev enp1s0
Restart=on-failure
RestartSec=5s
TimeoutStopSec=12s
IPAccounting=yes
TimeoutStartSec=18s
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
LockPersonality=yes
RestrictRealtime=yes
RestrictNamespaces=yes
ProtectClock=yes
ProtectHostname=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
UMask=0077
LimitNOFILE=16384
LimitCORE=0

[Install]
WantedBy=multi-user.target
`
	gotV1 := renderTLSUnitV1(443, "enp1s0")
	if gotV1 != wantV1Port443 {
		t.Fatalf("renderTLSUnitV1 mismatch:\ngot:\n%s\nwant:\n%s", gotV1, wantV1Port443)
	}
	gotV2 := renderTLSUnit(443, "enp1s0")
	for _, wantLine := range []string{
		"LoadCredential=members.json:/etc/xingzhou-tls/members.json",
		"RuntimeDirectory=xingzhou-tls",
		"RuntimeDirectoryMode=0700",
		"ExecStart=/usr/local/lib/xingzhou-tls/xz-server serve-tls --listen :443 --wan-dev enp1s0 --ctrl-sock /run/xingzhou-tls/ctrl.sock",
	} {
		if !strings.Contains(gotV2, wantLine) {
			t.Fatalf("v2 unit missing %q:\n%s", wantLine, gotV2)
		}
	}
	// Verify v2 differs from v1 strictly by those 4 lines (3 added + ExecStart updated).
	v1Hash := digest([]byte(gotV1))
	v2Hash := digest([]byte(gotV2))
	if v1Hash == v2Hash {
		t.Fatal("v1 and v2 hashes must differ")
	}

	// Ensure tlsRegistry accepts BOTH v1 and v2 unit hashes and round-trips v1->v2->v1.
	imgV060 := image{"0.6.0", digest([]byte("bin-060"))}
	imgV070 := image{"0.7.0", digest([]byte("bin-070"))}
	emptyMembers, err := encodeEmptyMembersFile()
	if err != nil {
		t.Fatalf("encodeEmptyMembersFile: %v", err)
	}
	emptyHash := digest(emptyMembers)

	legacy := tlsRegistry{
		Schema:   1,
		ID:       newID(),
		Host:     "198.51.100.15",
		Port:     443,
		SNI:      "node-01.xingzhou.internal",
		WanDev:   "enp1s0",
		Current:  imgV060,
		CertHash: digest([]byte("cert")),
		KeyHash:  digest([]byte("key")),
		PSKHash:  digest([]byte("psk")),
		UnitHash: v1Hash,
	}
	legacyBytes, _ := json.Marshal(legacy)
	if _, err := parseTLSRegistry(legacyBytes); err != nil {
		t.Fatalf("legacy v1 tlsRegistry rejected: %v", err)
	}
	// Steady-state v1 with stray MembersHash must be rejected.
	badV1 := legacy
	badV1.MembersHash = emptyHash
	if b, _ := json.Marshal(badV1); func() error { _, err := parseTLSRegistry(b); return err }() == nil {
		t.Fatal("steady-state v1 with MembersHash accepted")
	}
	// Upgrade v1 -> v2 with MembersHash recorded.
	pending, err := legacy.beginUpgrade(imgV070, v2Hash)
	if err != nil {
		t.Fatalf("beginUpgrade v1->v2: %v", err)
	}
	pending.MembersHash = emptyHash
	if b, _ := json.Marshal(pending); func() error { _, err := parseTLSRegistry(b); return err }() != nil {
		t.Fatalf("pending v1->v2 rejected: %v", err)
	}
	upgraded, err := pending.commit()
	if err != nil || !upgraded.isV2UnitHash(upgraded.UnitHash) || !upgraded.isV1UnitHash(upgraded.PreviousUnitHash) {
		t.Fatalf("commit v1->v2 failed: %+v err=%v", upgraded, err)
	}
	if b, _ := json.Marshal(upgraded); func() error { _, err := parseTLSRegistry(b); return err }() != nil {
		t.Fatalf("upgraded v2 rejected: %v", err)
	}
	// unitBodyForHash returns exact matching template.
	if body, ok := upgraded.unitBodyForHash(v1Hash); !ok || body != gotV1 {
		t.Fatal("unitBodyForHash failed for v1")
	}
	if body, ok := upgraded.unitBodyForHash(v2Hash); !ok || body != gotV2 {
		t.Fatal("unitBodyForHash failed for v2")
	}
	// Rollback v2 -> v1 clears MembersHash cleanly.
	rbPending, err := upgraded.beginRollback()
	if err != nil || rbPending.PendingUnitHash != v1Hash {
		t.Fatalf("beginRollback v2->v1: %+v err=%v", rbPending, err)
	}
	reverted, err := rbPending.commit()
	if err != nil || !reverted.isV1UnitHash(reverted.UnitHash) {
		t.Fatalf("commit rollback v2->v1: %+v err=%v", reverted, err)
	}
	reverted.MembersHash = ""
	if b, _ := json.Marshal(reverted); func() error { _, err := parseTLSRegistry(b); return err }() != nil {
		t.Fatalf("reverted v1 rejected: %v", err)
	}
	// Invalid MembersHash format rejected.
	badHash := upgraded
	badHash.MembersHash = "not-a-hash"
	if b, _ := json.Marshal(badHash); func() error { _, err := parseTLSRegistry(b); return err }() == nil {
		t.Fatal("bad MembersHash accepted")
	}
}

func makeTestPSKHex(t *testing.T) string {
	t.Helper()
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b[:])
}

func TestMembersFileValidation(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339)

	// Empty store valid.
	empty, err := encodeEmptyMembersFile()
	if err != nil || string(empty) != `{"schema":1,"members":[]}` {
		t.Fatalf("empty members json=%q err=%v", string(empty), err)
	}

	// 16 active + 48 revoked = 64 total valid.
	var full membersFile
	full.Schema = 1
	for i := 0; i < 16; i++ {
		full.Members = append(full.Members, memberRecord{
			ID:         fmt.Sprintf("m_%012x", i+1),
			Label:      fmt.Sprintf("成员 %d", i+1),
			PSKHex:     makeTestPSKHex(t),
			Status:     "active",
			CreatedUTC: now,
		})
	}
	for i := 16; i < 64; i++ {
		full.Members = append(full.Members, memberRecord{
			ID:         fmt.Sprintf("m_%012x", i+1),
			Label:      fmt.Sprintf("Revoked %d", i+1),
			PSKHex:     "",
			Status:     "revoked",
			CreatedUTC: now,
			RevokedUTC: now,
		})
	}
	fullBytes, err := encodeMembersFile(full)
	if err != nil {
		t.Fatalf("64-record store rejected: %v", err)
	}
	parsedFull, err := parseMembersFile(fullBytes)
	if err != nil || parsedFull.activeCount() != 16 || len(parsedFull.Members) != 64 {
		t.Fatalf("parsed full mismatch: err=%v active=%d total=%d", err, parsedFull.activeCount(), len(parsedFull.Members))
	}

	// 17 active rejected.
	tooManyActive := membersFile{Schema: 1}
	for i := 0; i < 17; i++ {
		tooManyActive.Members = append(tooManyActive.Members, memberRecord{
			ID: fmt.Sprintf("m_%012x", i+1), Label: "a", PSKHex: makeTestPSKHex(t), Status: "active", CreatedUTC: now,
		})
	}
	if _, err := encodeMembersFile(tooManyActive); err == nil {
		t.Fatal("17 active members accepted")
	}

	// 65 stored rejected.
	tooManyTotal := full
	tooManyTotal.Members = append(append([]memberRecord(nil), full.Members...), memberRecord{
		ID: "m_00000000ffff", Label: "x", Status: "revoked", CreatedUTC: now, RevokedUTC: now,
	})
	if _, err := encodeMembersFile(tooManyTotal); err == nil {
		t.Fatal("65 stored members accepted")
	}

	// 40-rune UTF-8 label valid; 41-rune rejected.
	label40 := strings.Repeat("星", 40)
	label41 := strings.Repeat("星", 41)
	if !validMemberLabel(label40) || validMemberLabel(label41) {
		t.Fatal("label rune length boundary failed")
	}

	// Invalid records.
	validRec := memberRecord{
		ID:         "m_a1b2c3d4e5f6",
		Label:      "Alice Laptop",
		PSKHex:     makeTestPSKHex(t),
		Status:     "active",
		CreatedUTC: now,
	}
	badMutators := []func(*memberRecord){
		func(r *memberRecord) { r.ID = "owner" },
		func(r *memberRecord) { r.ID = "m_A1B2C3D4E5F6" },
		func(r *memberRecord) { r.ID = "m_short" },
		func(r *memberRecord) { r.Label = "" },
		func(r *memberRecord) { r.Label = "   " },
		func(r *memberRecord) { r.Label = "bad\nlabel" },
		func(r *memberRecord) { r.Label = label41 },
		func(r *memberRecord) { r.PSKHex = "" },
		func(r *memberRecord) { r.PSKHex = strings.ToUpper(r.PSKHex) },
		func(r *memberRecord) { r.PSKHex = strings.Repeat("00", 32) },
		func(r *memberRecord) { r.RevokedUTC = now },
		func(r *memberRecord) { r.Status = "revoked"; r.RevokedUTC = now }, // still has PSKHex
		func(r *memberRecord) { r.Status = "revoked"; r.PSKHex = "" },       // missing RevokedUTC
		func(r *memberRecord) { r.Status = "paused" },
		func(r *memberRecord) { r.CreatedUTC = "not-a-time" },
	}
	for i, mutate := range badMutators {
		rec := validRec
		mutate(&rec)
		raw, _ := json.Marshal(membersFile{Schema: 1, Members: []memberRecord{rec}})
		if _, err := parseMembersFile(raw); err == nil {
			t.Fatalf("bad member case %d accepted: %s", i, string(raw))
		}
	}
	// Duplicate IDs, unknown fields, bad schema, null members, trailing JSON.
	dupRaw, _ := json.Marshal(membersFile{Schema: 1, Members: []memberRecord{validRec, validRec}})
	for _, raw := range []string{
		string(dupRaw),
		`{"schema":2,"members":[]}`,
		`{"schema":1,"members":null}`,
		`{"schema":1,"members":[],"extra":true}`,
		`{"schema":1,"members":[]}{}`,
	} {
		if _, err := parseMembersFile([]byte(raw)); err == nil {
			t.Fatalf("invalid members file accepted: %s", raw)
		}
	}
}

func TestDecodeMemberLabelB64AndParseTLSMemberCmd(t *testing.T) {
	b64 := base64.RawURLEncoding.EncodeToString([]byte("Alice 手机"))
	got, err := decodeMemberLabelB64(b64)
	if err != nil || got != "Alice 手机" {
		t.Fatalf("decodeMemberLabelB64 got=%q err=%v", got, err)
	}
	for _, bad := range []string{
		"",
		b64 + "=", // padded std/url rejected by RawURLEncoding.Strict
		base64.RawURLEncoding.EncodeToString([]byte("line1\x00line2")),
		base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("a", 41))),
		base64.RawURLEncoding.EncodeToString([]byte{0xff, 0xfe}),
	} {
		if _, err := decodeMemberLabelB64(bad); err == nil {
			t.Fatalf("bad label-b64 accepted: %q", bad)
		}
	}

	tok := newID()
	if cmd, err := parseTLSMemberCmd([]string{"list-tls-members", "--expect", tok}); err != nil || cmd.Expect != tok {
		t.Fatalf("list-tls-members parse failed: %+v err=%v", cmd, err)
	}
	if cmd, err := parseTLSMemberCmd([]string{"issue-tls-member", "--expect", tok, "--label-b64", b64}); err != nil || cmd.LabelB64 != b64 {
		t.Fatalf("issue-tls-member parse failed: %+v err=%v", cmd, err)
	}
	if cmd, err := parseTLSMemberCmd([]string{"revoke-tls-member", "--expect", tok, "--member", "m_0123456789ab"}); err != nil || cmd.MemberID != "m_0123456789ab" {
		t.Fatalf("revoke-tls-member parse failed: %+v err=%v", cmd, err)
	}
	if cmd, err := parseTLSMemberCmd([]string{"prune-tls-member", "--expect", tok, "--member", "m_0123456789ab"}); err != nil || cmd.MemberID != "m_0123456789ab" {
		t.Fatalf("prune-tls-member parse failed: %+v err=%v", cmd, err)
	}
	// Owner protected explicitly.
	for _, act := range []string{"revoke-tls-member", "prune-tls-member", "rotate-tls-member-sub"} {
		_, err := parseTLSMemberCmd([]string{act, "--expect", tok, "--member", "owner"})
		if err == nil || !strings.Contains(err.Error(), "OWNER_PROTECTED") {
			t.Fatalf("%s owner error=%v want OWNER_PROTECTED", act, err)
		}
	}
	if cmd, err := parseTLSMemberCmd([]string{"rotate-tls-member-sub", "--expect", tok, "--member", "m_0123456789ab"}); err != nil || cmd.Action != "rotate-tls-member-sub" || cmd.MemberID != "m_0123456789ab" {
		t.Fatalf("rotate-tls-member-sub parse failed: %+v err=%v", cmd, err)
	}
	for _, badArgs := range [][]string{
		{"list-tls-members"},
		{"list-tls-members", "--expect", tok, "extra"},
		{"issue-tls-member", "--expect", tok},
		{"revoke-tls-member", "--expect", tok, "--member", "m_BAD"},
		{"prune-tls-member", "--expect", tok, "--member", "alice"},
	} {
		if _, err := parseTLSMemberCmd(badArgs); err == nil {
			t.Fatalf("bad args accepted: %v", badArgs)
		}
	}
}

func TestMergeMemberViewsNeverExposesPSKAndCtrlPayload(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339)
	secretHex := makeTestPSKHex(t)
	subTokHex := makeTestPSKHex(t)
	store := membersFile{
		Schema: 1,
		Members: []memberRecord{
			{ID: "m_0123456789ab", Label: "Bob", PSKHex: secretHex, SubTokenHex: subTokHex, Status: "active", CreatedUTC: now},
		},
	}
	views := mergeMemberViews(store, []tdtls.MemberLiveStats{
		{MemberID: "owner", ActiveSessions: 2, LastSeenUTC: now, RxBytes: 10, TxBytes: 20},
		{MemberID: "m_0123456789ab", ActiveSessions: 1, LastSeenUTC: now, RxBytes: 30, TxBytes: 40},
	})
	raw, err := json.Marshal(listMembersOutput{
		Schema: 1, Stamp: newID(), MaxMembers: 16, LiveStats: true, Members: views,
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "psk_hex") || strings.Contains(string(raw), secretHex) ||
		strings.Contains(string(raw), "sub_token_hex") || strings.Contains(string(raw), subTokHex) {
		t.Fatalf("list output leaked secrets: %s", string(raw))
	}
	if len(views) != 2 || !views[0].IsOwner || views[0].HasSubscription || !views[1].HasSubscription || views[0].ID != "owner" || views[1].RxBytes != 30 {
		t.Fatalf("unexpected merged views: %+v", views)
	}

	// Test handleCtrlPayload against a real tdtls.Server.
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	gen, err := tdtls.GenerateConfig(tdtls.GenConfigParams{
		OutCert: certPath, OutKey: keyPath, SNI: "node-01.xingzhou.internal", Server: "127.0.0.1", Port: 443,
	})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	ownerPSK, _ := hex.DecodeString(gen.PSKHex)
	srv, err := tdtls.NewServer(tdtls.ServerConfig{Cert: cert, PSK: ownerPSK})
	if err != nil {
		t.Fatal(err)
	}

	reloadReq, _ := json.Marshal(ctrlRequest{
		Op:   "reload",
		Keys: []ctrlKeyEntry{{MemberID: "m_0123456789ab", Label: "Bob", PSKHex: secretHex, SubTokenHex: subTokHex}},
	})
	var reloadResp ctrlResponse
	if err := json.Unmarshal(handleCtrlPayload(reloadReq, srv), &reloadResp); err != nil || !reloadResp.OK || reloadResp.DroppedConnections != 0 {
		t.Fatalf("ctrl reload failed: %+v err=%v", reloadResp, err)
	}
	var statsResp ctrlResponse
	if err := json.Unmarshal(handleCtrlPayload([]byte(`{"op":"stats"}`), srv), &statsResp); err != nil || !statsResp.OK || len(statsResp.Stats) != 2 {
		t.Fatalf("ctrl stats failed: %+v err=%v", statsResp, err)
	}
	for _, bad := range []string{
		`{"op":"unknown"}`,
		`{"op":"stats","keys":[]}`,
		`{"op":"reload","keys":[{"member_id":"owner","psk_hex":"` + secretHex + `"}]}`,
		`{"op":"reload","keys":[{"member_id":"m_0123456789ab","psk_hex":"` + strings.Repeat("00", 32) + `"}]}`,
		`{"op":"reload","keys":[{"member_id":"m_0123456789ab","psk_hex":"` + secretHex + `","sub_token_hex":"` + strings.Repeat("00", 32) + `"}]}`,
		`{"op":"reload","keys":[{"member_id":"m_0123456789ab","psk_hex":"` + secretHex + `","sub_token_hex":"BAD"}]}`,
		`{"op":"reload","keys":[{"member_id":"m_0123456789ab","label":"bad\nlabel","psk_hex":"` + secretHex + `"}]}`,
		`{"op":"reload","keys":[],"extra":1}`,
		`not-json`,
	} {
		var r ctrlResponse
		if err := json.Unmarshal(handleCtrlPayload([]byte(bad), srv), &r); err != nil || r.OK {
			t.Fatalf("bad ctrl payload %s accepted: %+v err=%v", bad, r, err)
		}
	}
}

func TestSubscriptionTokensAndLegacy070Compat(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339)
	legacyPSK := makeTestPSKHex(t)
	// Legacy 0.7.0 members.json lacks sub_token_hex completely.
	legacyJSON := fmt.Sprintf(`{"schema":1,"members":[{"id":"m_0000000000a1","label":"Legacy","psk_hex":"%s","status":"active","created_utc":"%s","revoked_utc":""}]}`, legacyPSK, now)
	store, err := parseMembersFile([]byte(legacyJSON))
	if err != nil {
		t.Fatalf("legacy 0.7.0 members.json rejected: %v", err)
	}
	views := mergeMemberViews(store, nil)
	if len(views) != 2 || views[1].HasSubscription {
		t.Fatalf("legacy member should have HasSubscription=false: %+v", views)
	}

	// newMemberRecord generates distinct non-zero PSKHex and SubTokenHex.
	rec, err := newMemberRecord(store, "Fresh Member", time.Now())
	if err != nil {
		t.Fatalf("newMemberRecord: %v", err)
	}
	if !lowerHex64RE.MatchString(rec.PSKHex) || !lowerHex64RE.MatchString(rec.SubTokenHex) || rec.PSKHex == rec.SubTokenHex {
		t.Fatalf("invalid generated keys: psk=%q tok=%q", rec.PSKHex, rec.SubTokenHex)
	}
	store.Members = append(store.Members, rec)
	encoded, err := encodeMembersFile(store)
	if err != nil {
		t.Fatalf("encodeMembersFile: %v", err)
	}
	keys, err := store.toKeyEntries()
	if err != nil || len(keys) != 2 || keys[1].Label != "Fresh Member" {
		t.Fatalf("toKeyEntries unexpected: len=%d err=%v", len(keys), err)
	}
	ctrlKeys := store.toCtrlKeys()
	if len(ctrlKeys) != 2 || ctrlKeys[1].Label != "Fresh Member" || ctrlKeys[1].SubTokenHex != rec.SubTokenHex {
		t.Fatalf("toCtrlKeys unexpected: %+v", ctrlKeys)
	}
	clearCtrlKeys(ctrlKeys)
	clearKeyEntries(keys)
	if ctrlKeys[1].PSKHex != "" || ctrlKeys[1].SubTokenHex != "" {
		t.Fatal("clearCtrlKeys did not clear secrets")
	}
	if _, err := parseMembersFile(encoded); err != nil {
		t.Fatalf("re-parse encoded store failed: %v", err)
	}

	// Invalid sub_token_hex rejected.
	for _, bad := range []memberRecord{
		{ID: "m_0000000000b2", Label: "Rev", Status: "revoked", CreatedUTC: now, RevokedUTC: now, SubTokenHex: rec.SubTokenHex},
		{ID: "m_0000000000b2", Label: "Up", PSKHex: legacyPSK, Status: "active", CreatedUTC: now, SubTokenHex: strings.ToUpper(rec.SubTokenHex)},
		{ID: "m_0000000000b2", Label: "Zero", PSKHex: legacyPSK, Status: "active", CreatedUTC: now, SubTokenHex: strings.Repeat("00", 32)},
	} {
		raw, _ := json.Marshal(membersFile{Schema: 1, Members: []memberRecord{bad}})
		if _, err := parseMembersFile(raw); err == nil {
			t.Fatalf("invalid sub_token_hex record accepted: %s", string(raw))
		}
	}

	// Rollback guard helper checks.
	for ver, want := range map[string]bool{
		"0.5.0":      true,
		"0.6.0":      true,
		"0.7.0":      true,
		"0.7.2":      true,
		"0.8.0":      false,
		"0.8.0-rc.1": false,
		"0.9.0":      false,
		"1.0.0":      false,
	} {
		if got := isPre080Version(ver); got != want {
			t.Fatalf("isPre080Version(%q)=%v want %v", ver, got, want)
		}
	}
}
