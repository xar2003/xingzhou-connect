package tdtls

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	utls "github.com/metacubex/utls"
	"golang.org/x/crypto/hkdf"
)

var (
	// ErrRealityVerificationFailed indicates the peer did not prove knowledge of
	// the configured REALITY X25519 private key (e.g. wrong key, wrong short ID,
	// or fallback to the real decoy server).
	ErrRealityVerificationFailed = errors.New("reality verification failed")
)

// tlsSessionConn abstracts a post-handshake TLS 1.3 connection on the server so
// both legacy crypto/tls and utls REALITY share the exact TD-TLS-1 auth and
// multiplexing code paths.
type tlsSessionConn interface {
	net.Conn
	ExportKeyingMaterial(label string, context []byte, length int) ([]byte, error)
	TLSVersion() uint16
}

type stdTLSConn struct {
	*tls.Conn
}

func (c stdTLSConn) ExportKeyingMaterial(label string, context []byte, length int) ([]byte, error) {
	cs := c.Conn.ConnectionState()
	return cs.ExportKeyingMaterial(label, context, length)
}

func (c stdTLSConn) TLSVersion() uint16 {
	return c.Conn.ConnectionState().Version
}

type utlsSessionConn struct {
	*utls.Conn
}

func (c utlsSessionConn) ExportKeyingMaterial(label string, context []byte, length int) ([]byte, error) {
	cs := c.Conn.ConnectionState()
	return cs.ExportKeyingMaterial(label, context, length)
}

func (c utlsSessionConn) TLSVersion() uint16 {
	return c.Conn.ConnectionState().Version
}

func isAllZeroBytes(b []byte) bool {
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return acc == 0
}

// GenerateRealityKeyPair generates a fresh X25519 keypair encoded in unpadded
// base64url (43 chars) matching XTLS REALITY / sing-box conventions.
func GenerateRealityKeyPair() (privB64, pubB64 string, privRaw, pubRaw []byte, err error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", nil, nil, err
	}
	privRaw = append([]byte(nil), priv.Bytes()...)
	pubRaw = append([]byte(nil), priv.PublicKey().Bytes()...)
	privB64 = base64.RawURLEncoding.EncodeToString(privRaw)
	pubB64 = base64.RawURLEncoding.EncodeToString(pubRaw)
	return privB64, pubB64, privRaw, pubRaw, nil
}

// GenerateRealityShortID generates a random 8-byte REALITY short ID encoded as
// 16 lowercase hexadecimal characters.
func GenerateRealityShortID() (string, [8]byte, error) {
	var id [8]byte
	for attempt := 0; attempt < 8; attempt++ {
		if _, err := rand.Read(id[:]); err != nil {
			return "", [8]byte{}, err
		}
		if !isAllZeroBytes(id[:]) {
			return hex.EncodeToString(id[:]), id, nil
		}
	}
	return "", [8]byte{}, errors.New("csprng returned zero reality short_id")
}

// ParseRealityKey strictly decodes an unpadded 43-char base64url 32-byte
// X25519 key (public or private) and rejects all-zero keys.
func ParseRealityKey(b64 string) ([]byte, error) {
	s := strings.TrimSpace(b64)
	if len(s) != 43 {
		return nil, errors.New("invalid reality key length")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || len(raw) != 32 || isAllZeroBytes(raw) {
		clear(raw)
		return nil, errors.New("invalid reality key encoding")
	}
	return raw, nil
}

// ParseRealityShortID parses 1..16 hex characters and zero-pads to 8 bytes
// matching XTLS REALITY / sing-box convention.
func ParseRealityShortID(hexStr string) ([8]byte, error) {
	var out [8]byte
	s := strings.TrimSpace(hexStr)
	if len(s) < 1 || len(s) > 16 {
		return out, errors.New("invalid reality short_id length")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return out, errors.New("invalid reality short_id hex")
		}
	}
	padded := s
	if len(padded)%2 == 1 {
		padded += "0"
	}
	decoded, err := hex.DecodeString(padded)
	if err != nil || len(decoded) > 8 {
		return out, errors.New("invalid reality short_id")
	}
	copy(out[:], decoded)
	return out, nil
}

// dialReality performs an XTLS REALITY client handshake over raw using
// utls.HelloChrome_Auto, authenticates the server via HMAC-SHA512 over its
// ephemeral Ed25519 certificate public key without unsafe reflection, and
// unlocks TLS 1.3 ExportKeyingMaterial before returning the established *utls.UConn.
func dialReality(ctx context.Context, raw net.Conn, sni string, serverPubRaw []byte, shortID [8]byte) (*utls.UConn, error) {
	serverPubKey, err := ecdh.X25519().NewPublicKey(serverPubRaw)
	if err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("reality public key: %w", err)
	}

	now := time.Now()
	var (
		derivedAuthKey []byte
		verified       bool
	)
	defer func() {
		if len(derivedAuthKey) > 0 {
			clear(derivedAuthKey)
		}
	}()

	ucfg := &utls.Config{
		ServerName:             sni,
		InsecureSkipVerify:     true,
		SessionTicketsDisabled: true,
		MinVersion:             utls.VersionTLS13,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return ErrRealityVerificationFailed
			}
			certs := make([]*x509.Certificate, 0, len(rawCerts))
			for _, rawCert := range rawCerts {
				parsed, perr := x509.ParseCertificate(rawCert)
				if perr != nil {
					return ErrRealityVerificationFailed
				}
				certs = append(certs, parsed)
			}
			if pub, ok := certs[0].PublicKey.(ed25519.PublicKey); ok && len(derivedAuthKey) == 32 {
				h := hmac.New(sha512.New, derivedAuthKey)
				h.Write(pub)
				if subtle.ConstantTimeCompare(h.Sum(nil), certs[0].Signature) == 1 {
					verified = true
					return nil
				}
			}
			// If REALITY HMAC did not match, validate against system roots like a real
			// browser (if we were relayed to the real decoy site, this succeeds and the
			// post-handshake !verified check triggers a realistic decoy request & close).
			opts := x509.VerifyOptions{
				DNSName:       sni,
				CurrentTime:   now,
				Intermediates: x509.NewCertPool(),
			}
			for _, cert := range certs[1:] {
				opts.Intermediates.AddCert(cert)
			}
			if _, verr := certs[0].Verify(opts); verr != nil {
				return ErrRealityVerificationFailed
			}
			return nil
		},
	}

	uConn := utls.UClient(raw, ucfg, utls.HelloChrome_Auto)
	if err := uConn.BuildHandshakeState(); err != nil {
		_ = raw.Close()
		return nil, err
	}

	hello := uConn.HandshakeState.Hello
	if hello == nil || len(hello.Random) != 32 {
		_ = raw.Close()
		return nil, errors.New("reality: invalid ClientHello state")
	}
	hello.SessionId = make([]byte, 32)
	if len(hello.Raw) < 71 || hello.Raw[38] != 32 {
		if err := uConn.MarshalClientHello(); err != nil {
			_ = raw.Close()
			return nil, err
		}
	} else {
		copy(hello.Raw[39:71], hello.SessionId)
	}

	// Pick the X25519 ECDHE key matching utls.RealityServer's extraction order:
	// classical X25519 share first, then X25519MLKEM768 hybrid share fallback.
	ksk := uConn.HandshakeState.State13.KeyShareKeys
	if ksk == nil {
		_ = raw.Close()
		return nil, errors.New("reality: missing KeyShareKeys")
	}
	var ecdheKey *ecdh.PrivateKey
	hasX25519 := false
	hasHybrid := false
	for _, ks := range hello.KeyShares {
		if ks.Group == utls.X25519 && len(ks.Data) == 32 {
			hasX25519 = true
			break
		}
		if ks.Group == utls.X25519MLKEM768 && len(ks.Data) > 32 {
			hasHybrid = true
		}
	}
	if hasX25519 {
		ecdheKey = ksk.Ecdhe
	} else if hasHybrid && ksk.MlkemEcdhe != nil {
		ecdheKey = ksk.MlkemEcdhe
	} else {
		ecdheKey = ksk.Ecdhe
	}
	if ecdheKey == nil {
		_ = raw.Close()
		return nil, errors.New("reality: missing X25519 private key share")
	}

	shared, err := ecdheKey.ECDH(serverPubKey)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	derivedAuthKey = make([]byte, 32)
	_, hkdfErr := io.ReadFull(hkdf.New(sha256.New, shared, hello.Random[:20], []byte("REALITY")), derivedAuthKey)
	clear(shared)
	if hkdfErr != nil {
		_ = raw.Close()
		return nil, hkdfErr
	}

	// Embed REALITY metadata into SessionId[0:16] and seal with AES-256-GCM.
	hello.SessionId[0] = 1
	hello.SessionId[1] = 8
	hello.SessionId[2] = 2
	hello.SessionId[3] = 0
	binary.BigEndian.PutUint32(hello.SessionId[4:8], uint32(now.Unix()))
	copy(hello.SessionId[8:16], shortID[:])

	aesBlock, err := aes.NewCipher(derivedAuthKey)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	gcm, err := cipher.NewGCM(aesBlock)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	gcm.Seal(hello.SessionId[:0], hello.Random[20:], hello.SessionId[:16], hello.Raw)
	copy(hello.Raw[39:71], hello.SessionId)

	if err := uConn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}

	if !verified {
		go realityDecoyFallback(uConn, sni)
		return nil, ErrRealityVerificationFailed
	}

	cs := uConn.ConnectionState()
	if cs.Version != utls.VersionTLS13 {
		_ = uConn.Close()
		return nil, errors.New("tls 1.3 required")
	}
	// Clear RenegotiateOnceAsClient set by HelloChrome_Auto to enable TLS 1.3 EKM.
	ucfg.Renegotiation = utls.RenegotiateNever
	return uConn, nil
}

// realityDecoyFallback sends a brief bounded decoy HTTP/1.1 GET when a server
// fell back to a real CA-signed destination, then closes the socket cleanly.
func realityDecoyFallback(conn net.Conn, sni string) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n", sni)
	_, _ = conn.Write([]byte(req))
	var drain [2048]byte
	_, _ = io.CopyBuffer(io.Discard, io.LimitReader(conn, 16384), drain[:])
}
