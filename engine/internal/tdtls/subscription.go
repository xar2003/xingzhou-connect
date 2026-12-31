package tdtls

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	utls "github.com/metacubex/utls"
)

const (
	SubSchema    = "xingzhou-sub/v1"
	maxSubURILen = 2048
)

var (
	ErrSubCertMismatch  = errors.New("subscription certificate fingerprint mismatch")
	ErrSubAuthRejected  = errors.New("subscription authentication rejected or revoked")
	ErrSubConnectFailed = errors.New("subscription connection failed")
	ErrSubProtocol      = errors.New("subscription protocol error")

	subSNIRE   = regexp.MustCompile("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z][a-z0-9-]{0,62}$")
	subHex64RE = regexp.MustCompile("^[0-9a-fA-F]{64}$")
	subPortRE  = regexp.MustCompile("^[1-9][0-9]{0,4}$")
)

type SubscriptionPayload struct {
	Schema        string             `json:"schema"`
	ServerVersion string             `json:"server_version"`
	MemberID      string             `json:"member_id"`
	MemberLabel   string             `json:"member_label"`
	UpdatedUTC    string             `json:"updated_utc"`
	Nodes         []SubscriptionNode `json:"nodes"`
}

type SubscriptionNode struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	Protocol         string `json:"protocol"`
	Host             string `json:"host"`
	Port             int    `json:"port"`
	SNI              string `json:"sni"`
	CertSHA256       string `json:"cert_sha256,omitempty"`
	RealityPublicKey string `json:"reality_public_key,omitempty"`
	RealityShortID   string `json:"reality_short_id,omitempty"`
	PSKHex           string `json:"psk_hex"`
	MinIdle          int    `json:"min_idle"`
	MaxIdle          int    `json:"max_idle"`
	IdleTimeoutSec   int    `json:"idle_timeout_sec"`
	PaddingMin       int    `json:"padding_min"`
	PaddingMax       int    `json:"padding_max"`
	MinServerRev     string `json:"min_server_rev"`
}

type SubURIParams struct {
	Host             string
	Port             uint16
	SNI              string
	CertSHA256       string
	RealityPublicKey string
	RealityShortID   string
	SubToken         [32]byte
	Name             string
}

type SubFetchConfig struct {
	Host             string
	Port             uint16
	SNI              string
	CertSHA256       string
	RealityPublicKey string
	RealityShortID   string
	SubToken         [32]byte
	DialTCP          func(ctx context.Context, addr string) (net.Conn, error)
}

// FetchSubRequest is an alias for SubFetchConfig.
type FetchSubRequest = SubFetchConfig

func validSubHost(raw string) bool {
	ip, err := netip.ParseAddr(raw)
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	b := ip.As4()
	return b[0] != 0 && b[0] < 224
}

func validSubSNI(sni string) (string, bool) {
	clean := strings.ToLower(strings.TrimSpace(sni))
	if len(clean) == 0 || len(clean) > 253 || !subSNIRE.MatchString(clean) {
		return "", false
	}
	return clean, true
}

func validSubName(name string) bool {
	if !utf8.ValidString(name) {
		return false
	}
	count := 0
	for _, r := range name {
		if unicode.IsControl(r) {
			return false
		}
		count++
		if count > 40 {
			return false
		}
	}
	return true
}

func decodeNonZeroKeyHex(rawHex string) ([32]byte, error) {
	var out [32]byte
	clean := strings.TrimSpace(rawHex)
	if !subHex64RE.MatchString(clean) {
		return out, errors.New("expected 64 hex characters")
	}
	raw, err := hex.DecodeString(clean)
	if err != nil || len(raw) != 32 {
		clear(raw)
		return out, errors.New("invalid 32-byte hex key")
	}
	copy(out[:], raw)
	clear(raw)
	if isZeroPSK(out) {
		return out, errors.New("zero key is not allowed")
	}
	return out, nil
}

func buildXingzhouURIEx(uriHost, keyParam, host string, port int, sni, certSHA256, realityPubKey, realityShortID, keyHex, name string) (string, error) {
	cleanHost := strings.TrimSpace(host)
	if !validSubHost(cleanHost) || port < 1 || port > 65535 {
		return "", errors.New("invalid URI host or port")
	}
	cleanSNI, ok := validSubSNI(sni)
	if !ok {
		return "", errors.New("invalid URI SNI")
	}
	cleanPub := strings.TrimSpace(realityPubKey)
	cleanSID := strings.ToLower(strings.TrimSpace(realityShortID))
	cleanFP := strings.ToUpper(strings.TrimSpace(certSHA256))
	isReality := cleanPub != ""
	if isReality {
		if _, err := ParseRealityKey(cleanPub); err != nil {
			return "", errors.New("invalid URI reality public key")
		}
		if _, err := ParseRealityShortID(cleanSID); err != nil {
			return "", errors.New("invalid URI reality short_id")
		}
	} else {
		if !subHex64RE.MatchString(cleanFP) {
			return "", errors.New("invalid URI certificate fingerprint")
		}
	}
	keyBytes, err := decodeNonZeroKeyHex(keyHex)
	if err != nil {
		return "", err
	}
	encodedKey := base64.RawURLEncoding.EncodeToString(keyBytes[:])
	clear(keyBytes[:])

	cleanName := strings.TrimSpace(name)
	if !validSubName(cleanName) {
		return "", errors.New("invalid URI display name")
	}
	var sb strings.Builder
	if isReality {
		fmt.Fprintf(&sb, "xingzhou://%s?v=1&h=%s&p=%d&sni=%s&pbk=%s&sid=%s&%s=%s",
			uriHost, cleanHost, port, cleanSNI, cleanPub, cleanSID, keyParam, encodedKey)
	} else {
		fmt.Fprintf(&sb, "xingzhou://%s?v=1&h=%s&p=%d&sni=%s&fp=%s&%s=%s",
			uriHost, cleanHost, port, cleanSNI, cleanFP, keyParam, encodedKey)
	}
	if cleanName != "" {
		sb.WriteString("&n=")
		sb.WriteString(url.QueryEscape(cleanName))
	}
	return sb.String(), nil
}

// BuildShareURI encodes a static TD-TLS-1 node share URI using base64url(32B PSK).
func BuildShareURI(host string, port int, sni, certSHA256, pskHex, name string) (string, error) {
	return buildXingzhouURIEx("tls", "k", host, port, sni, certSHA256, "", "", pskHex, name)
}

// BuildShareURIEx encodes a static TD-TLS-1 share URI supporting REALITY (pbk+sid) or legacy (fp).
func BuildShareURIEx(host string, port int, sni, certSHA256, realityPubKey, realityShortID, pskHex, name string) (string, error) {
	return buildXingzhouURIEx("tls", "k", host, port, sni, certSHA256, realityPubKey, realityShortID, pskHex, name)
}

// BuildSubURI encodes a hosted TD-TLS-1 subscription URI using base64url(32B SubToken).
func BuildSubURI(host string, port int, sni, certSHA256, subTokenHex, name string) (string, error) {
	return buildXingzhouURIEx("sub", "tok", host, port, sni, certSHA256, "", "", subTokenHex, name)
}

// BuildSubURIEx encodes a hosted TD-TLS-1 subscription URI supporting REALITY (pbk+sid) or legacy (fp).
func BuildSubURIEx(host string, port int, sni, certSHA256, realityPubKey, realityShortID, subTokenHex, name string) (string, error) {
	return buildXingzhouURIEx("sub", "tok", host, port, sni, certSHA256, realityPubKey, realityShortID, subTokenHex, name)
}

// ParseSubURI strictly validates a xingzhou://sub?v=1... URI.
func ParseSubURI(raw string) (SubURIParams, error) {
	var zero SubURIParams
	if len(raw) == 0 || len(raw) > maxSubURILen || strings.TrimSpace(raw) != raw {
		return zero, errors.New("invalid subscription URI length or whitespace")
	}
	for _, r := range raw {
		if unicode.IsControl(r) {
			return zero, errors.New("control character in subscription URI")
		}
	}
	if !strings.HasPrefix(raw, "xingzhou://") {
		return zero, errors.New("unsupported subscription URI scheme")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "xingzhou" || u.Host != "sub" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.Fragment != "" || u.RawQuery == "" {
		return zero, errors.New("malformed subscription URI")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return zero, errors.New("malformed subscription query")
	}
	for k, vals := range q {
		if len(vals) != 1 {
			return zero, errors.New("duplicate query parameter")
		}
		switch k {
		case "v", "h", "p", "sni", "fp", "pbk", "sid", "tok", "n":
		default:
			return zero, errors.New("unknown query parameter")
		}
	}
	if q.Get("v") != "1" {
		return zero, errors.New("unsupported subscription URI version")
	}
	host := q.Get("h")
	if !validSubHost(host) {
		return zero, errors.New("subscription host must be a global IPv4 address")
	}
	portStr := q.Get("p")
	if !subPortRE.MatchString(portStr) {
		return zero, errors.New("invalid subscription port")
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return zero, errors.New("subscription port out of range")
	}
	sni, ok := validSubSNI(q.Get("sni"))
	if !ok {
		return zero, errors.New("invalid subscription SNI")
	}

	fpRaw := q.Get("fp")
	pbkRaw := q.Get("pbk")
	sidRaw := q.Get("sid")
	var (
		fp         string
		realityPub string
		realitySID string
	)
	if pbkRaw != "" || sidRaw != "" {
		if fpRaw != "" {
			return zero, errors.New("subscription URI cannot mix fp and pbk/sid")
		}
		if _, err := ParseRealityKey(pbkRaw); err != nil {
			return zero, errors.New("invalid subscription reality public key")
		}
		if _, err := ParseRealityShortID(sidRaw); err != nil {
			return zero, errors.New("invalid subscription reality short_id")
		}
		realityPub = pbkRaw
		realitySID = strings.ToLower(sidRaw)
	} else {
		if !subHex64RE.MatchString(fpRaw) {
			return zero, errors.New("invalid subscription certificate fingerprint")
		}
		fp = strings.ToUpper(fpRaw)
	}

	tokRaw := q.Get("tok")
	if tokRaw == "" {
		return zero, errors.New("missing subscription token")
	}
	decodedTok, err := base64.RawURLEncoding.Strict().DecodeString(tokRaw)
	if err != nil || len(decodedTok) != 32 {
		clear(decodedTok)
		return zero, errors.New("invalid subscription token encoding")
	}
	var tok [32]byte
	copy(tok[:], decodedTok)
	clear(decodedTok)
	if isZeroPSK(tok) {
		return zero, errors.New("zero subscription token rejected")
	}
	name := ""
	if vals, present := q["n"]; present {
		name = strings.TrimSpace(vals[0])
		if !validSubName(name) {
			clear(tok[:])
			return zero, errors.New("invalid subscription display name")
		}
	}
	return SubURIParams{
		Host:             host,
		Port:             uint16(portNum),
		SNI:              sni,
		CertSHA256:       fp,
		RealityPublicKey: realityPub,
		RealityShortID:   realitySID,
		SubToken:         tok,
		Name:             name,
	}, nil
}

// FetchSubscription connects over uTLS (TLS 1.3 via XTLS REALITY or legacy
// pinned cert SHA-256), authenticates exclusively with the member subscription
// token using AuthSubMagic, and returns the validated xingzhou-sub/v1 JSON bytes.
func FetchSubscription(ctx context.Context, cfg SubFetchConfig) ([]byte, error) {
	host := strings.TrimSpace(cfg.Host)
	if host == "" || cfg.Port == 0 || isZeroPSK(cfg.SubToken) {
		return nil, ErrSubProtocol
	}
	var (
		expectedPin [32]byte
		isReality   bool
		realityPub  []byte
		realitySID  [8]byte
		err         error
	)
	if strings.TrimSpace(cfg.RealityPublicKey) != "" {
		realityPub, err = ParseRealityKey(cfg.RealityPublicKey)
		if err != nil {
			return nil, ErrSubProtocol
		}
		realitySID, err = ParseRealityShortID(cfg.RealityShortID)
		if err != nil {
			return nil, ErrSubProtocol
		}
		isReality = true
	} else {
		fp := strings.ToUpper(strings.TrimSpace(cfg.CertSHA256))
		if !subHex64RE.MatchString(fp) {
			return nil, ErrSubProtocol
		}
		pinBytes, derr := hex.DecodeString(fp)
		if derr != nil || len(pinBytes) != 32 {
			return nil, ErrSubProtocol
		}
		copy(expectedPin[:], pinBytes)
	}

	sni := strings.TrimSpace(cfg.SNI)
	if sni == "" {
		sni = host
	}

	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	addr := net.JoinHostPort(host, strconv.Itoa(int(cfg.Port)))
	var raw net.Conn
	if cfg.DialTCP != nil {
		raw, err = cfg.DialTCP(dialCtx, addr)
	} else {
		d := net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		raw, err = d.DialContext(dialCtx, "tcp", addr)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSubConnectFailed, err)
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	var uc *utls.UConn
	if isReality {
		uc, err = dialReality(dialCtx, raw, sni, realityPub, realitySID)
		if err != nil {
			if errors.Is(err, ErrRealityVerificationFailed) {
				return nil, ErrSubCertMismatch
			}
			return nil, fmt.Errorf("%w: %v", ErrSubConnectFailed, err)
		}
	} else {
		ucfg := &utls.Config{
			ServerName:         sni,
			InsecureSkipVerify: true,
			MinVersion:         utls.VersionTLS13,
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if len(rawCerts) == 0 {
					return ErrSubCertMismatch
				}
				got := sha256.Sum256(rawCerts[0])
				if subtle.ConstantTimeCompare(got[:], expectedPin[:]) != 1 {
					return ErrSubCertMismatch
				}
				return nil
			},
		}

		uc = utls.UClient(raw, ucfg, utls.HelloChrome_Auto)
		if err := uc.HandshakeContext(dialCtx); err != nil {
			_ = raw.Close()
			if errors.Is(err, ErrSubCertMismatch) {
				return nil, ErrSubCertMismatch
			}
			return nil, fmt.Errorf("%w: %v", ErrSubConnectFailed, err)
		}
		cs := uc.ConnectionState()
		if cs.Version != utls.VersionTLS13 {
			_ = uc.Close()
			return nil, ErrSubProtocol
		}
		// Clear RenegotiateOnceAsClient set by HelloChrome_Auto to enable TLS 1.3 EKM.
		ucfg.Renegotiation = utls.RenegotiateNever
	}
	defer uc.Close()

	cs := uc.ConnectionState()
	ekm, err := cs.ExportKeyingMaterial(EKMLabel, nil, 32)
	if err != nil {
		return nil, ErrSubProtocol
	}

	authMac := computeAuthHMAC(cfg.SubToken[:], ekm)
	defer clear(authMac)
	padLen := randomPadLen(AuthPadMin, AuthPadMax)
	req := make([]byte, 4+32+2+padLen)
	defer clear(req)
	copy(req[0:4], AuthSubMagic[:])
	copy(req[4:36], authMac)
	binary.BigEndian.PutUint16(req[36:38], uint16(padLen))
	_, _ = rand.Read(req[38:])

	deadline := time.Now().Add(10 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = uc.SetDeadline(deadline)
	if _, err := uc.Write(req); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSubConnectFailed, err)
	}

	var respMagic [4]byte
	if _, err := io.ReadFull(uc, respMagic[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, ErrSubAuthRejected
		}
		return nil, fmt.Errorf("%w: %v", ErrSubConnectFailed, err)
	}
	if respMagic != AuthSubOKMagic {
		return nil, ErrSubAuthRejected
	}
	var respPadHdr [2]byte
	if _, err := io.ReadFull(uc, respPadHdr[:]); err != nil {
		return nil, ErrSubProtocol
	}
	respPad := int(binary.BigEndian.Uint16(respPadHdr[:]))
	if respPad < RespPadMin || respPad > RespPadMax {
		return nil, ErrSubProtocol
	}
	var discard [RespPadMax]byte
	if _, err := io.ReadFull(uc, discard[:respPad]); err != nil {
		return nil, ErrSubProtocol
	}
	var lenHdr [4]byte
	if _, err := io.ReadFull(uc, lenHdr[:]); err != nil {
		return nil, ErrSubProtocol
	}
	jsonLen := binary.BigEndian.Uint32(lenHdr[:])
	if jsonLen == 0 || jsonLen > MaxSubPayloadBytes {
		return nil, ErrSubProtocol
	}
	jsonBytes := make([]byte, int(jsonLen))
	if _, err := io.ReadFull(uc, jsonBytes); err != nil {
		clear(jsonBytes)
		return nil, ErrSubProtocol
	}
	if bytes.ContainsAny(jsonBytes, "\r\n") {
		clear(jsonBytes)
		return nil, ErrSubProtocol
	}

	var payload SubscriptionPayload
	dec := json.NewDecoder(bytes.NewReader(jsonBytes))
	if err := dec.Decode(&payload); err != nil || dec.Decode(new(any)) != io.EOF {
		clear(jsonBytes)
		return nil, ErrSubProtocol
	}
	if payload.Schema != SubSchema || len(payload.Nodes) < 1 {
		clear(jsonBytes)
		return nil, ErrSubProtocol
	}
	return jsonBytes, nil
}
