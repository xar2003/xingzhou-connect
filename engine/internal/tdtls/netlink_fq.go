package tdtls

import (
	"encoding/binary"
	"strings"
)

// Linux netlink constants for RTM_GETQDISC / RTM_NEWQDISC attribute parsing.
// Kept platform-independent so TLV decoding can be unit-tested on all OSes.
const (
	nlMsgTypeDone    = 3
	nlMsgTypeError   = 2
	nlMsgTypeNewQdisc = 36
	nlMsgHdrLen      = 16
	tcMsgLen         = 20

	tcaKind       = 1
	tcaStats      = 3
	tcaStats2     = 7
	tcaStatsQueue = 2
)

func nlAlign4(n int) int {
	return (n + 3) &^ 3
}

// parseNetlinkFqDropped extracts the cumulative dropped packet count for any
// "fq" qdisc matching ifIndex from a raw NETLINK_ROUTE RTM_NEWQDISC stream.
func parseNetlinkFqDropped(msg []byte, ifIndex int32) (uint64, bool) {
	var total uint64
	found := false
	off := 0
	for off+nlMsgHdrLen <= len(msg) {
		nlLen := int(binary.NativeEndian.Uint32(msg[off : off+4]))
		nlType := binary.NativeEndian.Uint16(msg[off+4 : off+6])
		if nlLen < nlMsgHdrLen || off+nlLen > len(msg) {
			break
		}
		if nlType == nlMsgTypeDone || nlType == nlMsgTypeError {
			break
		}
		if nlType == nlMsgTypeNewQdisc && nlLen >= nlMsgHdrLen+tcMsgLen {
			body := msg[off+nlMsgHdrLen : off+nlLen]
			idx := int32(binary.NativeEndian.Uint32(body[4:8]))
			if ifIndex == 0 || idx == ifIndex {
				if d, ok := parseQdiscAttrs(body[tcMsgLen:]); ok {
					total += d
					found = true
				}
			}
		}
		step := nlAlign4(nlLen)
		if step <= 0 {
			break
		}
		off += step
	}
	return total, found
}

func parseQdiscAttrs(attrs []byte) (uint64, bool) {
	isFQ := false
	var drops uint64
	hasStats2 := false
	hasStatsLegacy := false

	off := 0
	for off+4 <= len(attrs) {
		rtaLen := int(binary.NativeEndian.Uint16(attrs[off : off+2]))
		rtaType := binary.NativeEndian.Uint16(attrs[off+2 : off+4]) & 0x3fff
		if rtaLen < 4 || off+rtaLen > len(attrs) {
			break
		}
		val := attrs[off+4 : off+rtaLen]
		switch rtaType {
		case tcaKind:
			kind := strings.TrimRight(string(val), "\x00")
			isFQ = kind == "fq"
		case tcaStats2:
			if d, ok := parseStats2QueueDrops(val); ok {
				drops = d
				hasStats2 = true
			}
		case tcaStats:
			// struct tc_stats: bytes(u64 @ 0), packets(u32 @ 8), drops(u32 @ 12)
			if !hasStats2 && len(val) >= 16 {
				drops = uint64(binary.NativeEndian.Uint32(val[12:16]))
				hasStatsLegacy = true
			}
		}
		step := nlAlign4(rtaLen)
		if step <= 0 {
			break
		}
		off += step
	}
	if !isFQ || (!hasStats2 && !hasStatsLegacy) {
		return 0, false
	}
	return drops, true
}

func parseStats2QueueDrops(nested []byte) (uint64, bool) {
	off := 0
	for off+4 <= len(nested) {
		rtaLen := int(binary.NativeEndian.Uint16(nested[off : off+2]))
		rtaType := binary.NativeEndian.Uint16(nested[off+2 : off+4]) & 0x3fff
		if rtaLen < 4 || off+rtaLen > len(nested) {
			break
		}
		val := nested[off+4 : off+rtaLen]
		// struct gnet_stats_queue: qlen(u32 @ 0), backlog(u32 @ 4), drops(u32 @ 8)
		if rtaType == tcaStatsQueue && len(val) >= 12 {
			return uint64(binary.NativeEndian.Uint32(val[8:12])), true
		}
		step := nlAlign4(rtaLen)
		if step <= 0 {
			break
		}
		off += step
	}
	return 0, false
}
