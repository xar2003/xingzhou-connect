// Package tdtls implements the TD-TLS-1 AnyTLS wire protocol, pre-warmed uTLS
// client pool, TLS 1.3 relay server, ECDSA P-256 credential generator, and
// zero-subprocess server telemetry.
package tdtls

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const (
	ServerRev       = "1.8.0"
	ProtocolVersion = "TD-TLS-1"
	EKMLabel        = "EXPORTER-tokyodesk-tls-v1"

	CmdTCP   byte = 0x01
	CmdUDP   byte = 0x02
	CmdPing  byte = 0x03
	CmdTelem byte = 0x04
	CmdClose byte = 0x05

	FrameData byte = 0x10
	FrameFin  byte = 0x11
	FrameRst  byte = 0x12
	FramePad  byte = 0x13

	AtypIPv4   byte = 0x01
	AtypDomain byte = 0x03
	AtypIPv6   byte = 0x04

	StatusOK  byte = 0x00
	StatusErr byte = 0x01

	MaxFramePayload    = 32768
	MaxSubPayloadBytes = 32768
	AuthPadMin         = 16
	AuthPadMax         = 512
	RespPadMin         = 16
	RespPadMax         = 256
	CmdPadMax          = 1024
)

var (
	AuthMagic      = [4]byte{'X', 'Z', 'T', '1'}
	AuthOKMagic    = [4]byte{'X', 'Z', 'O', 'K'}
	AuthSubMagic   = [4]byte{'X', 'Z', 'S', '1'}
	AuthSubOKMagic = [4]byte{'X', 'Z', 'S', 'O'}
	ErrProtocol    = errors.New("tdtls protocol error")
	ErrClosed      = errors.New("tdtls client is unavailable")
)

func computeAuthHMAC(psk, ekm []byte) []byte {
	mac := hmac.New(sha256.New, psk)
	mac.Write(ekm)
	return mac.Sum(nil)
}

func randomPadLen(lo, hi int) int {
	if hi <= lo {
		return lo
	}
	var b [2]byte
	_, _ = rand.Read(b[:])
	span := hi - lo + 1
	return lo + int(binary.BigEndian.Uint16(b[:]))%span
}

func writeFrame(w io.Writer, ftype byte, payload []byte) error {
	if len(payload) > MaxFramePayload {
		return ErrProtocol
	}
	var hdr [3]byte
	hdr[0] = ftype
	binary.BigEndian.PutUint16(hdr[1:3], uint16(len(payload)))
	if len(payload) == 0 {
		_, err := w.Write(hdr[:])
		return err
	}
	// Combine header + payload into one write so TLS emits a single record.
	buf := make([]byte, 3+len(payload))
	copy(buf[:3], hdr[:])
	copy(buf[3:], payload)
	_, err := w.Write(buf)
	return err
}

func readFrame(r io.Reader, buf []byte) (byte, int, error) {
	var hdr [3]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, 0, err
	}
	n := int(binary.BigEndian.Uint16(hdr[1:3]))
	if n > MaxFramePayload || n > len(buf) {
		return 0, 0, ErrProtocol
	}
	if n > 0 {
		if _, err := io.ReadFull(r, buf[:n]); err != nil {
			return 0, 0, err
		}
	}
	return hdr[0], n, nil
}

func readTargetAddr(r io.Reader) (host string, port uint16, ip netip.Addr, err error) {
	var atyp [1]byte
	if _, err = io.ReadFull(r, atyp[:]); err != nil {
		return "", 0, netip.Addr{}, err
	}
	switch atyp[0] {
	case AtypIPv4:
		var b [6]byte
		if _, err = io.ReadFull(r, b[:]); err != nil {
			return "", 0, netip.Addr{}, err
		}
		ip = netip.AddrFrom4([4]byte(b[:4]))
		port = binary.BigEndian.Uint16(b[4:6])
		return ip.String(), port, ip, nil
	case AtypIPv6:
		var b [18]byte
		if _, err = io.ReadFull(r, b[:]); err != nil {
			return "", 0, netip.Addr{}, err
		}
		ip = netip.AddrFrom16([16]byte(b[:16])).Unmap()
		port = binary.BigEndian.Uint16(b[16:18])
		return ip.String(), port, ip, nil
	case AtypDomain:
		var lb [1]byte
		if _, err = io.ReadFull(r, lb[:]); err != nil {
			return "", 0, netip.Addr{}, err
		}
		dlen := int(lb[0])
		if dlen == 0 {
			return "", 0, netip.Addr{}, ErrProtocol
		}
		buf := make([]byte, dlen+2)
		if _, err = io.ReadFull(r, buf); err != nil {
			return "", 0, netip.Addr{}, err
		}
		host = string(buf[:dlen])
		port = binary.BigEndian.Uint16(buf[dlen : dlen+2])
		if parsed, parseErr := netip.ParseAddr(host); parseErr == nil {
			ip = parsed.Unmap()
		}
		return host, port, ip, nil
	default:
		return "", 0, netip.Addr{}, ErrProtocol
	}
}

func decodeUDPDatagram(frame []byte) (host string, port uint16, ip netip.Addr, payload []byte, err error) {
	if len(frame) < 4 {
		return "", 0, netip.Addr{}, nil, ErrProtocol
	}
	switch frame[0] {
	case AtypIPv4:
		if len(frame) < 1+4+2 {
			return "", 0, netip.Addr{}, nil, ErrProtocol
		}
		ip = netip.AddrFrom4([4]byte(frame[1:5]))
		port = binary.BigEndian.Uint16(frame[5:7])
		return ip.String(), port, ip, frame[7:], nil
	case AtypIPv6:
		if len(frame) < 1+16+2 {
			return "", 0, netip.Addr{}, nil, ErrProtocol
		}
		ip = netip.AddrFrom16([16]byte(frame[1:17])).Unmap()
		port = binary.BigEndian.Uint16(frame[17:19])
		return ip.String(), port, ip, frame[19:], nil
	case AtypDomain:
		dlen := int(frame[1])
		if dlen == 0 || len(frame) < 2+dlen+2 {
			return "", 0, netip.Addr{}, nil, ErrProtocol
		}
		host = string(frame[2 : 2+dlen])
		port = binary.BigEndian.Uint16(frame[2+dlen : 4+dlen])
		if parsed, parseErr := netip.ParseAddr(host); parseErr == nil {
			ip = parsed.Unmap()
		}
		return host, port, ip, frame[4+dlen:], nil
	default:
		return "", 0, netip.Addr{}, nil, ErrProtocol
	}
}

func encodeUDPDatagram(ap netip.AddrPort, payload []byte) ([]byte, error) {
	addr := ap.Addr().Unmap()
	var hdrLen int
	if addr.Is4() {
		hdrLen = 1 + 4 + 2
	} else if addr.Is6() {
		hdrLen = 1 + 16 + 2
	} else {
		return nil, ErrProtocol
	}
	if hdrLen+len(payload) > MaxFramePayload {
		return nil, ErrProtocol
	}
	out := make([]byte, hdrLen+len(payload))
	if addr.Is4() {
		out[0] = AtypIPv4
		a4 := addr.As4()
		copy(out[1:5], a4[:])
		binary.BigEndian.PutUint16(out[5:7], ap.Port())
	} else {
		out[0] = AtypIPv6
		a16 := addr.As16()
		copy(out[1:17], a16[:])
		binary.BigEndian.PutUint16(out[17:19], ap.Port())
	}
	copy(out[hdrLen:], payload)
	return out, nil
}

var disallowedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

func isDisallowedIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() || !ip.IsGlobalUnicast() {
		return true
	}
	for _, p := range disallowedPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func isDisallowedHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" || len(h) > 253 {
		return true
	}
	if h == "localhost" {
		return true
	}
	for _, tail := range []string{".local", ".internal", ".localhost", ".home.arpa"} {
		if strings.HasSuffix(h, tail) {
			return true
		}
	}
	return false
}

const decoyBody = "<!DOCTYPE html>\n" +
	"<html>\n<head>\n<title>Welcome to nginx!</title>\n" +
	"<style>\nhtml { color-scheme: light dark; }\nbody { width: 35em; margin: 0 auto;\nfont-family: Tahoma, Verdana, Arial, sans-serif; }\n</style>\n" +
	"</head>\n<body>\n<h1>Welcome to nginx!</h1>\n" +
	"<p>If you see this page, the nginx web server is successfully installed and\nworking. Further configuration is required.</p>\n" +
	"<p><em>Thank you for using nginx.</em></p>\n" +
	"</body>\n</html>\n"

// serveDecoyHTTPS writes a realistic static nginx HTTP/1.1 200 OK response to
// active probers or unauthenticated clients before closing the TLS connection.
func serveDecoyHTTPS(conn net.Conn) {
	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	resp := fmt.Sprintf(
		"HTTP/1.1 200 OK\r\n"+
			"Server: nginx/1.24.0\r\n"+
			"Date: %s\r\n"+
			"Content-Type: text/html; charset=utf-8\r\n"+
			"Content-Length: %s\r\n"+
			"Connection: close\r\n\r\n%s",
		time.Now().UTC().Format(time.RFC1123),
		strconv.Itoa(len(decoyBody)),
		decoyBody,
	)
	_, _ = conn.Write([]byte(resp))
	// Give the peer a brief chance to finish reading before TCP close.
	_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	var drain [64]byte
	_, _ = conn.Read(drain[:])
}
