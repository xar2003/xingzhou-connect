package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/xar2003/xingzhou-connect/engine/internal/tdtls"
)

const (
	tlsMembersSchema    = 1
	tlsMaxMembers       = tdtls.MaxActiveMembers
	tlsMaxStoredMembers = 64
	maxMembersFileSize  = 64 << 10
	ctrlMaxMsgBytes     = 32 << 10
	ctrlTimeout         = 3 * time.Second
)

var (
	memberIDRE   = regexp.MustCompile("^m_[0-9a-f]{12}$")
	lowerHex64RE = regexp.MustCompile("^[0-9a-f]{64}$")
)

type membersFile struct {
	Schema  int            `json:"schema"`
	Members []memberRecord `json:"members"`
}

type memberRecord struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	PSKHex      string `json:"psk_hex"`
	SubTokenHex string `json:"sub_token_hex,omitempty"`
	Status      string `json:"status"`
	CreatedUTC  string `json:"created_utc"`
	RevokedUTC  string `json:"revoked_utc"`
}

type memberPublicView struct {
	ID              string `json:"id"`
	Label           string `json:"label"`
	Status          string `json:"status"`
	IsOwner         bool   `json:"is_owner"`
	HasSubscription bool   `json:"has_subscription"`
	CreatedUTC      string `json:"created_utc"`
	RevokedUTC      string `json:"revoked_utc"`
	ActiveSessions  int    `json:"active_sessions"`
	LastSeenUTC     string `json:"last_seen_utc"`
	RxBytes         uint64 `json:"rx_bytes"`
	TxBytes         uint64 `json:"tx_bytes"`
}

type listMembersOutput struct {
	Schema     int                `json:"schema"`
	Stamp      string             `json:"stamp"`
	MaxMembers int                `json:"max_members"`
	LiveStats  bool               `json:"live_stats"`
	Members    []memberPublicView `json:"members"`
}

type issueMemberOutput struct {
	Schema      int              `json:"schema"`
	Stamp       string           `json:"stamp"`
	HotReloaded bool             `json:"hot_reloaded"`
	Member      memberPublicView `json:"member"`
	ClientJSON  string           `json:"client_json"`
	ShareURI    string           `json:"share_uri,omitempty"`
	SubURI      string           `json:"sub_uri,omitempty"`
}

type rotateMemberSubOutput struct {
	Schema      int              `json:"schema"`
	Stamp       string           `json:"stamp"`
	HotReloaded bool             `json:"hot_reloaded"`
	Member      memberPublicView `json:"member"`
	SubURI      string           `json:"sub_uri"`
}

type revokeMemberOutput struct {
	Schema             int    `json:"schema"`
	Stamp              string `json:"stamp"`
	MemberID           string `json:"member_id"`
	Status             string `json:"status"`
	HotReloaded        bool   `json:"hot_reloaded"`
	DroppedConnections int    `json:"dropped_connections"`
}

type pruneMemberOutput struct {
	Schema   int    `json:"schema"`
	Stamp    string `json:"stamp"`
	MemberID string `json:"member_id"`
	Pruned   bool   `json:"pruned"`
}

type ctrlKeyEntry struct {
	MemberID    string `json:"member_id"`
	Label       string `json:"label,omitempty"`
	PSKHex      string `json:"psk_hex"`
	SubTokenHex string `json:"sub_token_hex,omitempty"`
}

type ctrlRequest struct {
	Op   string         `json:"op"`
	Keys []ctrlKeyEntry `json:"keys,omitempty"`
}

type ctrlResponse struct {
	OK                 bool                    `json:"ok"`
	Error              string                  `json:"error,omitempty"`
	DroppedConnections int                     `json:"dropped_connections,omitempty"`
	Stats              []tdtls.MemberLiveStats `json:"stats,omitempty"`
}

type tlsMemberCmd struct {
	Action   string
	Expect   string
	LabelB64 string
	MemberID string
}

func validMemberLabel(label string) bool {
	if !utf8.ValidString(label) || strings.TrimSpace(label) == "" {
		return false
	}
	count := 0
	for _, r := range label {
		if unicode.IsControl(r) {
			return false
		}
		count++
		if count > 40 {
			return false
		}
	}
	return count >= 1
}

func decodeMemberLabelB64(b64 string) (string, error) {
	if len(b64) == 0 || len(b64) > 256 {
		return "", errors.New("INVALID_LABEL: base64url label is empty or too long")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(b64)
	if err != nil {
		return "", errors.New("INVALID_LABEL: invalid base64url encoding")
	}
	label := strings.TrimSpace(string(raw))
	if !validMemberLabel(label) {
		return "", errors.New("INVALID_LABEL: label must be 1..40 printable UTF-8 characters")
	}
	return label, nil
}

func isZeroKeyBytes(b []byte) bool {
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return acc == 0
}

func parseMembersFile(data []byte) (membersFile, error) {
	if len(data) == 0 || len(data) > maxMembersFileSize {
		return membersFile{}, unsafeState
	}
	var doc membersFile
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&doc); err != nil || d.Decode(new(any)) != io.EOF {
		return membersFile{}, unsafeState
	}
	if doc.Schema != tlsMembersSchema || doc.Members == nil || len(doc.Members) > tlsMaxStoredMembers {
		return membersFile{}, unsafeState
	}
	seen := make(map[string]struct{}, len(doc.Members))
	active := 0
	for i := range doc.Members {
		r := doc.Members[i]
		if !memberIDRE.MatchString(r.ID) || !validMemberLabel(r.Label) {
			return membersFile{}, unsafeState
		}
		if _, dup := seen[r.ID]; dup {
			return membersFile{}, unsafeState
		}
		seen[r.ID] = struct{}{}
		if r.CreatedUTC == "" {
			return membersFile{}, unsafeState
		}
		if _, err := time.Parse(time.RFC3339, r.CreatedUTC); err != nil {
			return membersFile{}, unsafeState
		}
		switch r.Status {
		case "active":
			if !lowerHex64RE.MatchString(r.PSKHex) || r.RevokedUTC != "" {
				return membersFile{}, unsafeState
			}
			psk, err := hex.DecodeString(r.PSKHex)
			if err != nil || len(psk) != 32 || isZeroKeyBytes(psk) {
				clear(psk)
				return membersFile{}, unsafeState
			}
			clear(psk)
			if r.SubTokenHex != "" {
				if !lowerHex64RE.MatchString(r.SubTokenHex) {
					return membersFile{}, unsafeState
				}
				tok, err := hex.DecodeString(r.SubTokenHex)
				if err != nil || len(tok) != 32 || isZeroKeyBytes(tok) {
					clear(tok)
					return membersFile{}, unsafeState
				}
				clear(tok)
			}
			active++
			if active > tlsMaxMembers {
				return membersFile{}, unsafeState
			}
		case "revoked":
			if r.PSKHex != "" || r.SubTokenHex != "" || r.RevokedUTC == "" {
				return membersFile{}, unsafeState
			}
			if _, err := time.Parse(time.RFC3339, r.RevokedUTC); err != nil {
				return membersFile{}, unsafeState
			}
		default:
			return membersFile{}, unsafeState
		}
	}
	return doc, nil
}

func encodeMembersFile(doc membersFile) ([]byte, error) {
	if doc.Members == nil {
		doc.Members = []memberRecord{}
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	if _, err := parseMembersFile(raw); err != nil {
		clear(raw)
		return nil, err
	}
	return raw, nil
}

func encodeEmptyMembersFile() ([]byte, error) {
	return encodeMembersFile(membersFile{
		Schema:  tlsMembersSchema,
		Members: []memberRecord{},
	})
}

func (f membersFile) activeCount() int {
	n := 0
	for i := range f.Members {
		if f.Members[i].Status == "active" {
			n++
		}
	}
	return n
}

func (f membersFile) toKeyEntries() ([]tdtls.KeyEntry, error) {
	out := make([]tdtls.KeyEntry, 0, f.activeCount())
	for i := range f.Members {
		r := f.Members[i]
		if r.Status != "active" {
			continue
		}
		raw, err := hex.DecodeString(r.PSKHex)
		if err != nil || len(raw) != 32 || isZeroKeyBytes(raw) {
			clear(raw)
			clearKeyEntries(out)
			return nil, unsafeState
		}
		var entry tdtls.KeyEntry
		entry.MemberID = r.ID
		entry.Label = r.Label
		copy(entry.PSK[:], raw)
		clear(raw)
		if r.SubTokenHex != "" {
			tokRaw, err := hex.DecodeString(r.SubTokenHex)
			if err != nil || len(tokRaw) != 32 || isZeroKeyBytes(tokRaw) {
				clear(tokRaw)
				clear(entry.PSK[:])
				clearKeyEntries(out)
				return nil, unsafeState
			}
			copy(entry.SubToken[:], tokRaw)
			clear(tokRaw)
		}
		out = append(out, entry)
	}
	return out, nil
}

func (f membersFile) toCtrlKeys() []ctrlKeyEntry {
	out := make([]ctrlKeyEntry, 0, f.activeCount())
	for i := range f.Members {
		r := f.Members[i]
		if r.Status == "active" {
			out = append(out, ctrlKeyEntry{
				MemberID:    r.ID,
				Label:       r.Label,
				PSKHex:      r.PSKHex,
				SubTokenHex: r.SubTokenHex,
			})
		}
	}
	return out
}

func clearKeyEntries(entries []tdtls.KeyEntry) {
	for i := range entries {
		clear(entries[i].PSK[:])
		clear(entries[i].SubToken[:])
	}
}

func clearCtrlKeys(keys []ctrlKeyEntry) {
	for i := range keys {
		keys[i].PSKHex = ""
		keys[i].SubTokenHex = ""
	}
}

func newSubTokenHex() (string, error) {
	var tok [32]byte
	for attempt := 0; attempt < 8; attempt++ {
		if _, err := rand.Read(tok[:]); err != nil {
			return "", err
		}
		if !isZeroKeyBytes(tok[:]) {
			break
		}
	}
	if isZeroKeyBytes(tok[:]) {
		return "", errors.New("KEY_GEN_FAILED: CSPRNG returned zero subscription token")
	}
	tokHex := hex.EncodeToString(tok[:])
	clear(tok[:])
	return tokHex, nil
}

func isPre080Version(ver string) bool {
	core, _, _ := strings.Cut(strings.TrimSpace(ver), "-")
	parts := strings.Split(core, ".")
	if len(parts) < 2 {
		return false
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return false
	}
	return major == 0 && minor < 8
}

func (f membersFile) hasID(id string) bool {
	for i := range f.Members {
		if f.Members[i].ID == id {
			return true
		}
	}
	return false
}

func newMemberRecord(existing membersFile, label string, now time.Time) (memberRecord, error) {
	var id string
	for attempt := 0; attempt < 8; attempt++ {
		var b [6]byte
		if _, err := rand.Read(b[:]); err != nil {
			return memberRecord{}, err
		}
		cand := "m_" + hex.EncodeToString(b[:])
		if !existing.hasID(cand) {
			id = cand
			break
		}
	}
	if id == "" {
		return memberRecord{}, errors.New("ID_EXHAUSTED: could not allocate unique member id")
	}
	var psk [32]byte
	for attempt := 0; attempt < 8; attempt++ {
		if _, err := rand.Read(psk[:]); err != nil {
			return memberRecord{}, err
		}
		if !isZeroKeyBytes(psk[:]) {
			break
		}
	}
	if isZeroKeyBytes(psk[:]) {
		return memberRecord{}, errors.New("KEY_GEN_FAILED: CSPRNG returned zero key")
	}
	pskHex := hex.EncodeToString(psk[:])
	clear(psk[:])
	subTokenHex := ""
	for attempt := 0; attempt < 4; attempt++ {
		cand, err := newSubTokenHex()
		if err != nil {
			return memberRecord{}, err
		}
		if cand != pskHex {
			subTokenHex = cand
			break
		}
	}
	if subTokenHex == "" {
		return memberRecord{}, errors.New("KEY_GEN_FAILED: could not generate independent subscription token")
	}
	return memberRecord{
		ID:          id,
		Label:       label,
		PSKHex:      pskHex,
		SubTokenHex: subTokenHex,
		Status:      "active",
		CreatedUTC:  now.UTC().Format(time.RFC3339),
		RevokedUTC:  "",
	}, nil
}

func mergeMemberViews(store membersFile, stats []tdtls.MemberLiveStats) []memberPublicView {
	byID := make(map[string]tdtls.MemberLiveStats, len(stats))
	for _, st := range stats {
		byID[st.MemberID] = st
	}
	out := make([]memberPublicView, 0, 1+len(store.Members))
	ownerStats := byID[tdtls.OwnerMemberID]
	out = append(out, memberPublicView{
		ID:              tdtls.OwnerMemberID,
		Label:           "Owner",
		Status:          "active",
		IsOwner:         true,
		HasSubscription: false,
		CreatedUTC:      "",
		RevokedUTC:      "",
		ActiveSessions:  ownerStats.ActiveSessions,
		LastSeenUTC:     ownerStats.LastSeenUTC,
		RxBytes:         ownerStats.RxBytes,
		TxBytes:         ownerStats.TxBytes,
	})
	for i := range store.Members {
		r := store.Members[i]
		st := byID[r.ID]
		out = append(out, memberPublicView{
			ID:              r.ID,
			Label:           r.Label,
			Status:          r.Status,
			IsOwner:         false,
			HasSubscription: r.Status == "active" && r.SubTokenHex != "",
			CreatedUTC:      r.CreatedUTC,
			RevokedUTC:      r.RevokedUTC,
			ActiveSessions:  st.ActiveSessions,
			LastSeenUTC:     st.LastSeenUTC,
			RxBytes:         st.RxBytes,
			TxBytes:         st.TxBytes,
		})
	}
	return out
}

func parseTLSMemberCmd(args []string) (tlsMemberCmd, error) {
	if len(args) < 3 || args[1] != "--expect" || !hexID.MatchString(args[2]) {
		return tlsMemberCmd{}, usage
	}
	cmd := tlsMemberCmd{
		Action: args[0],
		Expect: args[2],
	}
	switch args[0] {
	case "list-tls-members":
		if len(args) != 3 {
			return tlsMemberCmd{}, usage
		}
		return cmd, nil
	case "issue-tls-member":
		if len(args) != 5 || args[3] != "--label-b64" || args[4] == "" {
			return tlsMemberCmd{}, usage
		}
		cmd.LabelB64 = args[4]
		return cmd, nil
	case "revoke-tls-member", "prune-tls-member", "rotate-tls-member-sub":
		if len(args) != 5 || args[3] != "--member" || args[4] == "" {
			return tlsMemberCmd{}, usage
		}
		cmd.MemberID = args[4]
		if cmd.MemberID == tdtls.OwnerMemberID {
			return tlsMemberCmd{}, errors.New("OWNER_PROTECTED: the owner key cannot be revoked, rotated, or pruned")
		}
		if !memberIDRE.MatchString(cmd.MemberID) {
			return tlsMemberCmd{}, errors.New("INVALID_MEMBER_ID: expected m_<12 lowercase hex>")
		}
		return cmd, nil
	default:
		return tlsMemberCmd{}, usage
	}
}

func parseCtrlKeys(keys []ctrlKeyEntry) ([]tdtls.KeyEntry, error) {
	if len(keys) > tlsMaxMembers {
		return nil, errors.New("too many active members")
	}
	seen := make(map[string]struct{}, len(keys))
	out := make([]tdtls.KeyEntry, 0, len(keys))
	for i := range keys {
		id := keys[i].MemberID
		pskHex := keys[i].PSKHex
		if !memberIDRE.MatchString(id) || !lowerHex64RE.MatchString(pskHex) {
			clearKeyEntries(out)
			return nil, errors.New("invalid member key entry")
		}
		if _, dup := seen[id]; dup {
			clearKeyEntries(out)
			return nil, errors.New("duplicate member id")
		}
		seen[id] = struct{}{}
		raw, err := hex.DecodeString(pskHex)
		if err != nil || len(raw) != 32 || isZeroKeyBytes(raw) {
			clear(raw)
			clearKeyEntries(out)
			return nil, errors.New("invalid member psk")
		}
		var entry tdtls.KeyEntry
		entry.MemberID = id
		if keys[i].Label != "" {
			if !validMemberLabel(keys[i].Label) {
				clear(raw)
				clearKeyEntries(out)
				return nil, errors.New("invalid member label")
			}
			entry.Label = keys[i].Label
		}
		copy(entry.PSK[:], raw)
		clear(raw)
		if keys[i].SubTokenHex != "" {
			if !lowerHex64RE.MatchString(keys[i].SubTokenHex) {
				clear(entry.PSK[:])
				clearKeyEntries(out)
				return nil, errors.New("invalid member subscription token")
			}
			tokRaw, err := hex.DecodeString(keys[i].SubTokenHex)
			if err != nil || len(tokRaw) != 32 || isZeroKeyBytes(tokRaw) {
				clear(tokRaw)
				clear(entry.PSK[:])
				clearKeyEntries(out)
				return nil, errors.New("invalid member subscription token")
			}
			copy(entry.SubToken[:], tokRaw)
			clear(tokRaw)
		}
		out = append(out, entry)
	}
	return out, nil
}

func handleCtrlPayload(raw []byte, srv *tdtls.Server) []byte {
	encodeResp := func(r ctrlResponse) []byte {
		b, err := json.Marshal(r)
		if err != nil {
			return []byte(`{"ok":false,"error":"marshal error"}` + "\n")
		}
		return append(b, '\n')
	}
	if len(raw) == 0 || len(raw) > ctrlMaxMsgBytes || srv == nil {
		return encodeResp(ctrlResponse{OK: false, Error: "invalid request"})
	}
	var req ctrlRequest
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&req); err != nil || d.Decode(new(any)) != io.EOF {
		clearCtrlKeys(req.Keys)
		return encodeResp(ctrlResponse{OK: false, Error: "invalid json"})
	}
	defer clearCtrlKeys(req.Keys)

	switch req.Op {
	case "reload":
		entries, err := parseCtrlKeys(req.Keys)
		if err != nil {
			return encodeResp(ctrlResponse{OK: false, Error: err.Error()})
		}
		dropped := srv.UpdateMembers(entries)
		clearKeyEntries(entries)
		return encodeResp(ctrlResponse{OK: true, DroppedConnections: dropped})
	case "stats":
		if req.Keys != nil {
			return encodeResp(ctrlResponse{OK: false, Error: "unexpected keys field"})
		}
		return encodeResp(ctrlResponse{OK: true, Stats: srv.MemberStats()})
	default:
		return encodeResp(ctrlResponse{OK: false, Error: "unsupported op"})
	}
}
