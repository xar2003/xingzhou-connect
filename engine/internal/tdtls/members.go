package tdtls

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"net"
	"sort"
	"sync/atomic"
	"time"
)

const (
	OwnerMemberID    = "owner"
	MaxActiveMembers = 16
	maxTrackedStats  = 256
)

type KeyEntry struct {
	MemberID string
	Label    string
	PSK      [32]byte
	SubToken [32]byte
}

type MemberLiveStats struct {
	MemberID       string `json:"member_id"`
	ActiveSessions int    `json:"active_sessions"`
	LastSeenUTC    string `json:"last_seen_utc"`
	RxBytes        uint64 `json:"rx_bytes"`
	TxBytes        uint64 `json:"tx_bytes"`
}

// KeyRing is an immutable snapshot of authorized PSK slots swapped atomically
// on member updates. Slot 0 is always the owner key.
type KeyRing struct {
	entries []KeyEntry
}

func isZeroPSK(psk [32]byte) bool {
	var acc byte
	for _, b := range psk {
		acc |= b
	}
	return acc == 0
}

func newKeyRing(ownerPSK [32]byte, active []KeyEntry) *KeyRing {
	entries := make([]KeyEntry, 0, 1+min(len(active), MaxActiveMembers))
	entries = append(entries, KeyEntry{
		MemberID: OwnerMemberID,
		PSK:      ownerPSK,
	})
	seen := make(map[string]struct{}, len(active)+1)
	seen[OwnerMemberID] = struct{}{}
	added := 0
	for _, entry := range active {
		if added >= MaxActiveMembers {
			break
		}
		if entry.MemberID == "" || entry.MemberID == OwnerMemberID || isZeroPSK(entry.PSK) {
			continue
		}
		if _, dup := seen[entry.MemberID]; dup {
			continue
		}
		seen[entry.MemberID] = struct{}{}
		entries = append(entries, KeyEntry{
			MemberID: entry.MemberID,
			PSK:      entry.PSK,
		})
		added++
	}
	return &KeyRing{entries: entries}
}

// Verify checks gotMAC against every slot in the keyring without early exit so
// execution time does not leak which slot matched.
func (r *KeyRing) Verify(ekm, gotMAC []byte) (string, bool) {
	if r == nil || len(r.entries) == 0 || len(gotMAC) != sha256.Size {
		return "", false
	}
	matchedIdx := -1
	matched := 0
	for i := range r.entries {
		expected := computeAuthHMAC(r.entries[i].PSK[:], ekm)
		eq := subtle.ConstantTimeCompare(gotMAC, expected)
		clear(expected)
		take := subtle.ConstantTimeSelect(matched, 0, eq)
		matchedIdx = subtle.ConstantTimeSelect(take, i, matchedIdx)
		matched |= eq
	}
	if matched == 1 && matchedIdx >= 0 && matchedIdx < len(r.entries) {
		return r.entries[matchedIdx].MemberID, true
	}
	return "", false
}

func (r *KeyRing) contains(memberID string) bool {
	if r == nil {
		return false
	}
	for i := range r.entries {
		if r.entries[i].MemberID == memberID {
			return true
		}
	}
	return false
}

// SubKeyRing is an immutable snapshot of subscription-only authentication
// tokens swapped atomically on member updates. It never includes the owner key.
type SubKeyRing struct {
	entries []KeyEntry
}

func newSubKeyRing(active []KeyEntry) *SubKeyRing {
	entries := make([]KeyEntry, 0, min(len(active), MaxActiveMembers))
	seen := make(map[string]struct{}, len(active))
	added := 0
	for _, entry := range active {
		if added >= MaxActiveMembers {
			break
		}
		if entry.MemberID == "" || entry.MemberID == OwnerMemberID || isZeroPSK(entry.PSK) || isZeroPSK(entry.SubToken) {
			continue
		}
		if _, dup := seen[entry.MemberID]; dup {
			continue
		}
		seen[entry.MemberID] = struct{}{}
		entries = append(entries, KeyEntry{
			MemberID: entry.MemberID,
			Label:    entry.Label,
			PSK:      entry.PSK,
			SubToken: entry.SubToken,
		})
		added++
	}
	return &SubKeyRing{entries: entries}
}

// VerifySub checks gotMAC against every active subscription token without early
// exit so execution time does not leak which slot matched.
func (r *SubKeyRing) VerifySub(ekm, gotMAC []byte) (KeyEntry, bool) {
	if r == nil || len(r.entries) == 0 || len(gotMAC) != sha256.Size {
		return KeyEntry{}, false
	}
	matchedIdx := -1
	matched := 0
	for i := range r.entries {
		expected := computeAuthHMAC(r.entries[i].SubToken[:], ekm)
		eq := subtle.ConstantTimeCompare(gotMAC, expected)
		clear(expected)
		take := subtle.ConstantTimeSelect(matched, 0, eq)
		matchedIdx = subtle.ConstantTimeSelect(take, i, matchedIdx)
		matched |= eq
	}
	if matched == 1 && matchedIdx >= 0 && matchedIdx < len(r.entries) {
		return r.entries[matchedIdx], true
	}
	return KeyEntry{}, false
}

// memberCounter stores strictly aggregate counters: zero domains, SNIs, or IPs.
type memberCounter struct {
	activeSessions atomic.Int64
	lastSeenUnix   atomic.Int64
	rxBytes        atomic.Uint64
	txBytes        atomic.Uint64
}

func (c *memberCounter) touchNow() {
	if c == nil {
		return
	}
	c.lastSeenUnix.Store(time.Now().UTC().Unix())
}

func (c *memberCounter) addRx(n uint64) {
	if c == nil || n == 0 {
		return
	}
	c.rxBytes.Add(n)
	c.lastSeenUnix.Store(time.Now().UTC().Unix())
}

func (c *memberCounter) addTx(n uint64) {
	if c == nil || n == 0 {
		return
	}
	c.txBytes.Add(n)
	c.lastSeenUnix.Store(time.Now().UTC().Unix())
}

type activeMemberConn struct {
	memberID string
	conn     net.Conn
	cancel   context.CancelFunc
}

func (s *Server) registerMemberConn(memberID string, conn net.Conn, cancel context.CancelFunc) (*activeMemberConn, *memberCounter) {
	s.membersMu.Lock()
	if !s.keyRing.Load().contains(memberID) {
		s.membersMu.Unlock()
		return nil, nil
	}
	ctr := s.memberStats[memberID]
	if ctr == nil {
		ctr = &memberCounter{}
		s.memberStats[memberID] = ctr
	}
	ac := &activeMemberConn{
		memberID: memberID,
		conn:     conn,
		cancel:   cancel,
	}
	conns := s.memberConns[memberID]
	if conns == nil {
		conns = make(map[*activeMemberConn]struct{})
		s.memberConns[memberID] = conns
	}
	conns[ac] = struct{}{}
	ctr.activeSessions.Add(1)
	ctr.touchNow()
	s.membersMu.Unlock()
	return ac, ctr
}

func (s *Server) unregisterMemberConn(ac *activeMemberConn, ctr *memberCounter) {
	if ac == nil {
		return
	}
	s.membersMu.Lock()
	if conns := s.memberConns[ac.memberID]; conns != nil {
		delete(conns, ac)
		if len(conns) == 0 {
			delete(s.memberConns, ac.memberID)
		}
	}
	s.membersMu.Unlock()
	if ctr != nil {
		ctr.activeSessions.Add(-1)
		ctr.touchNow()
	}
}

// UpdateMembers atomically swaps the active keyring and subscription token ring
// (always retaining owner for tunnel auth) and immediately cancels and closes
// every live connection belonging to a non-owner member removed from active.
func (s *Server) UpdateMembers(active []KeyEntry) int {
	nextRing := newKeyRing(s.ownerPSK, active)
	nextSubRing := newSubKeyRing(active)
	activeSet := make(map[string]struct{}, len(nextRing.entries))
	for i := range nextRing.entries {
		activeSet[nextRing.entries[i].MemberID] = struct{}{}
	}
	s.keyRing.Store(nextRing)
	s.subKeyRing.Store(nextSubRing)

	var toDrop []*activeMemberConn
	s.membersMu.Lock()
	for id := range activeSet {
		if s.memberStats[id] == nil {
			s.memberStats[id] = &memberCounter{}
		}
	}
	for id, conns := range s.memberConns {
		if id == OwnerMemberID {
			continue
		}
		if _, keep := activeSet[id]; keep {
			continue
		}
		for ac := range conns {
			toDrop = append(toDrop, ac)
		}
		delete(s.memberConns, id)
	}
	if len(s.memberStats) > maxTrackedStats {
		for id, ctr := range s.memberStats {
			if _, keep := activeSet[id]; keep {
				continue
			}
			if ctr.activeSessions.Load() == 0 {
				delete(s.memberStats, id)
			}
		}
	}
	s.membersMu.Unlock()

	for _, ac := range toDrop {
		ac.cancel()
		_ = ac.conn.Close()
	}
	return len(toDrop)
}

// MemberStats returns a deterministic snapshot of live aggregate counters for
// all known/seen members without recording any destinations, domains, or SNIs.
func (s *Server) MemberStats() []MemberLiveStats {
	s.membersMu.Lock()
	out := make([]MemberLiveStats, 0, len(s.memberStats))
	for id, ctr := range s.memberStats {
		lastSeen := ""
		if unix := ctr.lastSeenUnix.Load(); unix > 0 {
			lastSeen = time.Unix(unix, 0).UTC().Format(time.RFC3339)
		}
		active := int(ctr.activeSessions.Load())
		if active < 0 {
			active = 0
		}
		out = append(out, MemberLiveStats{
			MemberID:       id,
			ActiveSessions: active,
			LastSeenUTC:    lastSeen,
			RxBytes:        ctr.rxBytes.Load(),
			TxBytes:        ctr.txBytes.Load(),
		})
	}
	s.membersMu.Unlock()

	sort.Slice(out, func(i, j int) bool {
		if out[i].MemberID == OwnerMemberID {
			return out[j].MemberID != OwnerMemberID
		}
		if out[j].MemberID == OwnerMemberID {
			return false
		}
		return out[i].MemberID < out[j].MemberID
	})
	return out
}
