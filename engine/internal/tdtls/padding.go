package tdtls

import (
	"crypto/rand"
	"encoding/binary"
	"io"
)

const (
	// Keep every coalesced [FrameData + FramePad] write well below TLS 1.3's
	// 16384-byte max record plaintext so the outer TLS record layer emits a
	// single randomized ciphertext record per write.
	maxObfRecordWrite = 14000
	obfPacketLimit    = 8
)

// writeCoalescedDataPad writes [FrameData(chunk)] and optional [FramePad(padLen)]
// in ONE single w.Write() call so the outer TLS 1.3 record encrypts payload and
// random padding together into a single randomized ciphertext record.
func writeCoalescedDataPad(w io.Writer, chunk []byte, padLen int) error {
	if len(chunk) > MaxFramePayload || padLen < 0 || padLen > MaxFramePayload {
		return ErrProtocol
	}
	if padLen == 0 {
		return writeFrame(w, FrameData, chunk)
	}
	total := 3 + len(chunk) + 3 + padLen
	buf := make([]byte, total)
	buf[0] = FrameData
	binary.BigEndian.PutUint16(buf[1:3], uint16(len(chunk)))
	copy(buf[3:3+len(chunk)], chunk)

	padOff := 3 + len(chunk)
	buf[padOff] = FramePad
	binary.BigEndian.PutUint16(buf[padOff+1:padOff+3], uint16(padLen))
	_, _ = rand.Read(buf[padOff+3:])

	_, err := w.Write(buf)
	return err
}

// writeObfuscatedData implements symmetric AnyTLS-style coalesced fragment and
// padding shaping over existing FrameData (0x10) and FramePad (0x13) wire
// frames, destroying inner TLS ClientHello/ServerHello length fingerprints on
// the first 8 packets while preserving zero-overhead bulk throughput after.
func writeObfuscatedData(w io.Writer, pktIndex int, data []byte, padMin, padMax int) error {
	if len(data) == 0 {
		return nil
	}
	if pktIndex >= obfPacketLimit || padMax <= 0 {
		for off := 0; off < len(data); {
			end := off + MaxFramePayload
			if end > len(data) {
				end = len(data)
			}
			if err := writeFrame(w, FrameData, data[off:end]); err != nil {
				return err
			}
			off = end
		}
		return nil
	}

	clampPad := func(chunkLen, lo, hi int) int {
		if hi < lo {
			hi = lo
		}
		avail := maxObfRecordWrite - 6 - chunkLen
		if avail <= 0 {
			return 0
		}
		if lo > avail {
			lo = avail
		}
		if hi > avail {
			hi = avail
		}
		return randomPadLen(lo, hi)
	}

	if pktIndex == 0 {
		if len(data) >= 120 {
			base := min(len(data), 1600)
			loSplit := max(base*30/100, 1)
			hiSplit := max(base*70/100, loSplit)
			if hiSplit >= len(data) {
				hiSplit = len(data) - 1
			}
			if loSplit > hiSplit {
				loSplit = hiSplit
			}
			split := randomPadLen(loSplit, hiSplit)

			// Emit first fragment, then remaining bytes (as a single second fragment
			// for typical handshake payloads, or bounded chunks if unusually large).
			pLo := max(padMin, 80)
			pHi := max(padMax, 480)
			frag1 := data[:split]
			if err := writeCoalescedDataPad(w, frag1, clampPad(len(frag1), pLo, pHi)); err != nil {
				return err
			}
			rest := data[split:]
			const maxRestChunk = 12000
			for off := 0; off < len(rest); {
				end := off + maxRestChunk
				if end > len(rest) {
					end = len(rest)
				}
				frag := rest[off:end]
				if err := writeCoalescedDataPad(w, frag, clampPad(len(frag), pLo, pHi)); err != nil {
					return err
				}
				off = end
			}
			return nil
		}
		pLo := max(padMin, 80)
		pHi := max(padMax, 420)
		return writeCoalescedDataPad(w, data, clampPad(len(data), pLo, pHi))
	}

	// pktIndex in 1..7
	pLo := max(padMin, 48)
	pHi := max(padMax, 360)
	for off := 0; off < len(data); {
		rem := len(data) - off
		var chunkLen int
		if pktIndex <= 4 && rem > 3200 {
			chunkLen = randomPadLen(1200, 3200)
		} else if rem > 12000 {
			chunkLen = 12000
		} else {
			chunkLen = rem
		}
		chunk := data[off : off+chunkLen]
		if err := writeCoalescedDataPad(w, chunk, clampPad(len(chunk), pLo, pHi)); err != nil {
			return err
		}
		off += chunkLen
	}
	return nil
}
