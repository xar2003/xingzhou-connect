package tdtls

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ClientNodesFile is compatible with both personal 1.8.0 and Universal 0.3.0.
type ClientNodesFile struct {
	Schema     string       `json:"schema"`
	ActiveNode string       `json:"active_node"`
	Nodes      []ClientNode `json:"nodes"`
}

type ClientNode struct {
	ID               string `json:"id"`
	Label            string `json:"label"`
	Server           string `json:"server"`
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

// RealityConfigFile is the server-side systemd credential file stored at
// /etc/xingzhou-tls/reality.json (mode 0600).
type RealityConfigFile struct {
	Schema      int      `json:"schema"`
	PrivateKey  string   `json:"private_key"`
	PublicKey   string   `json:"public_key"`
	ShortID     string   `json:"short_id"`
	Dest        string   `json:"dest"`
	ServerNames []string `json:"server_names"`
}

// ParseRealityConfigFile strictly validates a server reality.json document and
// returns the parsed metadata alongside the 32-byte X25519 private key.
func ParseRealityConfigFile(raw []byte) (RealityConfigFile, []byte, error) {
	if len(raw) == 0 || len(raw) > 8192 {
		return RealityConfigFile{}, nil, fmt.Errorf("invalid reality config size")
	}
	var rc RealityConfigFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rc); err != nil || dec.Decode(new(any)) != io.EOF {
		return RealityConfigFile{}, nil, fmt.Errorf("invalid reality config json")
	}
	if rc.Schema != 1 {
		return RealityConfigFile{}, nil, fmt.Errorf("unsupported reality config schema")
	}
	privRaw, err := ParseRealityKey(rc.PrivateKey)
	if err != nil {
		return RealityConfigFile{}, nil, fmt.Errorf("invalid reality private_key")
	}
	privECDH, err := ecdh.X25519().NewPrivateKey(privRaw)
	if err != nil {
		clear(privRaw)
		return RealityConfigFile{}, nil, fmt.Errorf("invalid reality x25519 key")
	}
	expectedPub := base64.RawURLEncoding.EncodeToString(privECDH.PublicKey().Bytes())
	if rc.PublicKey != expectedPub {
		clear(privRaw)
		return RealityConfigFile{}, nil, fmt.Errorf("reality public_key does not match private_key")
	}
	if _, err := ParseRealityShortID(rc.ShortID); err != nil {
		clear(privRaw)
		return RealityConfigFile{}, nil, fmt.Errorf("invalid reality short_id")
	}
	rc.ShortID = strings.ToLower(strings.TrimSpace(rc.ShortID))
	rc.Dest = strings.TrimSpace(rc.Dest)
	if _, _, err := net.SplitHostPort(rc.Dest); err != nil {
		clear(privRaw)
		return RealityConfigFile{}, nil, fmt.Errorf("invalid reality dest")
	}
	if len(rc.ServerNames) == 0 {
		clear(privRaw)
		return RealityConfigFile{}, nil, fmt.Errorf("reality server_names cannot be empty")
	}
	cleanNames := make([]string, 0, len(rc.ServerNames))
	for _, sn := range rc.ServerNames {
		c := strings.ToLower(strings.TrimSpace(sn))
		if c == "" {
			clear(privRaw)
			return RealityConfigFile{}, nil, fmt.Errorf("empty reality server_name")
		}
		cleanNames = append(cleanNames, c)
	}
	rc.ServerNames = cleanNames
	return rc, privRaw, nil
}

type GenRealityConfigParams struct {
	OutRealityJSON string
	OutPSK         string
	OutClientJSON  string
	SNI            string
	Dest           string
	Server         string
	Port           int
	NodeID         string
	Label          string
	ExistingPSKHex string
}

type GenRealityConfigResult struct {
	PrivateKeyB64 string
	PublicKeyB64  string
	ShortID       string
	Dest          string
	PSKHex        string
	RealityJSON   []byte
	ClientJSON    []byte
}

// GenerateRealityConfig generates X25519 REALITY server credentials, a 16-hex
// short ID, a 32-byte PSK (or reuses ExistingPSKHex when migrating in-place),
// and a matching xingzhou-contract/v1 tls-nodes.json document.
func GenerateRealityConfig(p GenRealityConfigParams) (GenRealityConfigResult, error) {
	sni := strings.ToLower(strings.TrimSpace(p.SNI))
	server := strings.TrimSpace(p.Server)
	if sni == "" || server == "" || p.Port < 1 || p.Port > 65535 {
		return GenRealityConfigResult{}, fmt.Errorf("invalid gen-reality-config arguments")
	}
	if p.NodeID == "" {
		p.NodeID = "node-01"
	}
	if p.Label == "" {
		p.Label = "Xingzhou Node 01 (REALITY)"
	}
	dest := strings.TrimSpace(p.Dest)
	if dest == "" {
		dest = net.JoinHostPort(sni, "443")
	} else if _, _, err := net.SplitHostPort(dest); err != nil {
		return GenRealityConfigResult{}, fmt.Errorf("invalid reality dest")
	}

	privB64, pubB64, privRaw, pubRaw, err := GenerateRealityKeyPair()
	if err != nil {
		return GenRealityConfigResult{}, err
	}
	clear(privRaw)
	clear(pubRaw)

	shortID, _, err := GenerateRealityShortID()
	if err != nil {
		return GenRealityConfigResult{}, err
	}

	var pskHex string
	if strings.TrimSpace(p.ExistingPSKHex) != "" {
		rawPSK, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(p.ExistingPSKHex)))
		if err != nil || len(rawPSK) != 32 {
			clear(rawPSK)
			return GenRealityConfigResult{}, fmt.Errorf("invalid existing psk")
		}
		var arr [32]byte
		copy(arr[:], rawPSK)
		clear(rawPSK)
		if isZeroPSK(arr) {
			return GenRealityConfigResult{}, fmt.Errorf("invalid zero existing psk")
		}
		pskHex = hex.EncodeToString(arr[:])
		clear(arr[:])
	} else {
		var psk [32]byte
		for attempt := 0; attempt < 8; attempt++ {
			if _, err := rand.Read(psk[:]); err != nil {
				return GenRealityConfigResult{}, err
			}
			if !isZeroPSK(psk) {
				break
			}
		}
		if isZeroPSK(psk) {
			return GenRealityConfigResult{}, fmt.Errorf("csprng returned zero psk")
		}
		pskHex = hex.EncodeToString(psk[:])
		clear(psk[:])
	}

	rcDoc := RealityConfigFile{
		Schema:      1,
		PrivateKey:  privB64,
		PublicKey:   pubB64,
		ShortID:     shortID,
		Dest:        dest,
		ServerNames: []string{sni},
	}
	realityJSON, err := json.MarshalIndent(rcDoc, "", "  ")
	if err != nil {
		return GenRealityConfigResult{}, err
	}
	realityJSON = append(realityJSON, '\n')

	clientDoc := ClientNodesFile{
		Schema:     "xingzhou-contract/v1",
		ActiveNode: p.NodeID,
		Nodes: []ClientNode{
			{
				ID:               p.NodeID,
				Label:            p.Label,
				Server:           server,
				Port:             p.Port,
				SNI:              sni,
				RealityPublicKey: pubB64,
				RealityShortID:   shortID,
				PSKHex:           pskHex,
				MinIdle:          3,
				MaxIdle:          8,
				IdleTimeoutSec:   90,
				PaddingMin:       16,
				PaddingMax:       256,
				MinServerRev:     ServerRev,
			},
		},
	}
	clientJSON, err := json.MarshalIndent(clientDoc, "", "  ")
	if err != nil {
		clear(realityJSON)
		return GenRealityConfigResult{}, err
	}
	clientJSON = append(clientJSON, '\n')

	for _, path := range []string{p.OutRealityJSON, p.OutPSK, p.OutClientJSON} {
		if path != "" && path != "-" {
			if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
				clear(realityJSON)
				clear(clientJSON)
				return GenRealityConfigResult{}, err
			}
		}
	}
	if p.OutRealityJSON != "" {
		if err := os.WriteFile(p.OutRealityJSON, realityJSON, 0600); err != nil {
			clear(realityJSON)
			clear(clientJSON)
			return GenRealityConfigResult{}, err
		}
	}
	if p.OutPSK != "" {
		if err := os.WriteFile(p.OutPSK, []byte(pskHex+"\n"), 0600); err != nil {
			clear(realityJSON)
			clear(clientJSON)
			return GenRealityConfigResult{}, err
		}
	}
	if p.OutClientJSON != "" && p.OutClientJSON != "-" {
		if err := os.WriteFile(p.OutClientJSON, clientJSON, 0600); err != nil {
			clear(realityJSON)
			clear(clientJSON)
			return GenRealityConfigResult{}, err
		}
	}

	return GenRealityConfigResult{
		PrivateKeyB64: privB64,
		PublicKeyB64:  pubB64,
		ShortID:       shortID,
		Dest:          dest,
		PSKHex:        pskHex,
		RealityJSON:   realityJSON,
		ClientJSON:    clientJSON,
	}, nil
}

type GenConfigParams struct {
	OutCert       string
	OutKey        string
	OutPSK        string
	OutClientJSON string
	SNI           string
	Server        string
	Port          int
	NodeID        string
	Label         string
	KeyType       string // "ecdsa-p256" (default, required for authentic HelloChrome_Auto) or "ed25519"
}

type GenConfigResult struct {
	CertSHA256 string
	PSKHex     string
	CertPEM    []byte
	KeyPEM     []byte
	ClientJSON []byte
}

func GenerateConfig(p GenConfigParams) (GenConfigResult, error) {
	if p.SNI == "" || p.Server == "" || p.Port < 1 || p.Port > 65535 {
		return GenConfigResult{}, fmt.Errorf("invalid gen-tls-config arguments")
	}
	if p.NodeID == "" {
		p.NodeID = "node-01"
	}
	if p.Label == "" {
		p.Label = "Xingzhou Node 01 (TD-TLS-1)"
	}
	if p.KeyType == "" {
		// Chrome 133 (utls.HelloChrome_Auto) does not advertise Ed25519 in TLS
		// signature_algorithms; ECDSA P-256 is Chrome's primary TLS 1.3 algorithm.
		p.KeyType = "ecdsa-p256"
	}

	var (
		pub  crypto.PublicKey
		priv crypto.Signer
		err  error
	)
	switch strings.ToLower(p.KeyType) {
	case "ecdsa-p256", "p256", "ecdsa":
		ecKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			return GenConfigResult{}, e
		}
		pub, priv = &ecKey.PublicKey, ecKey
	case "ed25519":
		pub, priv, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return GenConfigResult{}, err
		}
	default:
		return GenConfigResult{}, fmt.Errorf("unsupported key-type %q (use ecdsa-p256 or ed25519)", p.KeyType)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return GenConfigResult{}, err
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: p.SNI,
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{p.SNI},
	}
	if parsedIP := net.ParseIP(p.Server); parsedIP != nil {
		tmpl.IPAddresses = []net.IP{parsedIP}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return GenConfigResult{}, err
	}
	sum := sha256.Sum256(der)
	certSHA256 := strings.ToUpper(hex.EncodeToString(sum[:]))

	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return GenConfigResult{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	var psk [32]byte
	if _, err := rand.Read(psk[:]); err != nil {
		return GenConfigResult{}, err
	}
	pskHex := hex.EncodeToString(psk[:])

	doc := ClientNodesFile{
		Schema:     "xingzhou-contract/v1",
		ActiveNode: p.NodeID,
		Nodes: []ClientNode{
			{
				ID:             p.NodeID,
				Label:          p.Label,
				Server:         p.Server,
				Port:           p.Port,
				SNI:            p.SNI,
				CertSHA256:     certSHA256,
				PSKHex:         pskHex,
				MinIdle:        3,
				MaxIdle:        8,
				IdleTimeoutSec: 90,
				PaddingMin:     16,
				PaddingMax:     256,
				MinServerRev:   ServerRev,
			},
		},
	}
	clientJSON, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return GenConfigResult{}, err
	}
	clientJSON = append(clientJSON, '\n')

	for _, path := range []string{p.OutCert, p.OutKey, p.OutPSK, p.OutClientJSON} {
		if path != "" && path != "-" {
			if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
				return GenConfigResult{}, err
			}
		}
	}
	if p.OutCert != "" {
		if err := os.WriteFile(p.OutCert, certPEM, 0644); err != nil {
			return GenConfigResult{}, err
		}
	}
	if p.OutKey != "" {
		if err := os.WriteFile(p.OutKey, keyPEM, 0600); err != nil {
			return GenConfigResult{}, err
		}
	}
	if p.OutPSK != "" {
		if err := os.WriteFile(p.OutPSK, []byte(pskHex+"\n"), 0600); err != nil {
			return GenConfigResult{}, err
		}
	}
	if p.OutClientJSON != "" && p.OutClientJSON != "-" {
		if err := os.WriteFile(p.OutClientJSON, clientJSON, 0600); err != nil {
			return GenConfigResult{}, err
		}
	}

	return GenConfigResult{
		CertSHA256: certSHA256,
		PSKHex:     pskHex,
		CertPEM:    certPEM,
		KeyPEM:     keyPEM,
		ClientJSON: clientJSON,
	}, nil
}

// BuildMemberClientJSON produces a deterministic single-node xingzhou-contract/v1
// client document for an issued managed member (legacy pinned-cert mode) without
// touching disk.
func BuildMemberClientJSON(host string, port int, sni, certSHA256, memberID, label, pskHex string) ([]byte, error) {
	return BuildMemberClientJSONEx(host, port, sni, certSHA256, "", "", memberID, label, pskHex)
}

// BuildMemberClientJSONEx produces a deterministic single-node xingzhou-contract/v1
// client document supporting either XTLS REALITY (realityPubKey + realityShortID)
// or legacy pinned-cert (certSHA256) mode without touching disk.
func BuildMemberClientJSONEx(host string, port int, sni, certSHA256, realityPubKey, realityShortID, memberID, label, pskHex string) ([]byte, error) {
	if host == "" || port < 1 || port > 65535 || sni == "" || memberID == "" || label == "" {
		return nil, fmt.Errorf("invalid member client config arguments")
	}
	cleanPub := strings.TrimSpace(realityPubKey)
	cleanSID := strings.ToLower(strings.TrimSpace(realityShortID))
	cleanFP := strings.ToUpper(strings.TrimSpace(certSHA256))
	if cleanPub != "" {
		if _, err := ParseRealityKey(cleanPub); err != nil {
			return nil, fmt.Errorf("invalid reality public key")
		}
		if _, err := ParseRealityShortID(cleanSID); err != nil {
			return nil, fmt.Errorf("invalid reality short id")
		}
		cleanFP = ""
	} else if cleanFP == "" {
		return nil, fmt.Errorf("invalid member client config arguments")
	}

	rawPSK, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(pskHex)))
	if err != nil || len(rawPSK) != 32 {
		clear(rawPSK)
		return nil, fmt.Errorf("invalid member psk")
	}
	var pskArr [32]byte
	copy(pskArr[:], rawPSK)
	clear(rawPSK)
	if isZeroPSK(pskArr) {
		return nil, fmt.Errorf("invalid zero member psk")
	}
	cleanPSKHex := hex.EncodeToString(pskArr[:])
	clear(pskArr[:])

	doc := ClientNodesFile{
		Schema:     "xingzhou-contract/v1",
		ActiveNode: memberID,
		Nodes: []ClientNode{
			{
				ID:               memberID,
				Label:            label,
				Server:           host,
				Port:             port,
				SNI:              strings.ToLower(strings.TrimSpace(sni)),
				CertSHA256:       cleanFP,
				RealityPublicKey: cleanPub,
				RealityShortID:   cleanSID,
				PSKHex:           cleanPSKHex,
				MinIdle:          3,
				MaxIdle:          8,
				IdleTimeoutSec:   90,
				PaddingMin:       16,
				PaddingMax:       256,
				MinServerRev:     ServerRev,
			},
		},
	}
	clientJSON, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(clientJSON, '\n'), nil
}
