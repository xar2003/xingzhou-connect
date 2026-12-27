package tdtls

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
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
	ID             string `json:"id"`
	Label          string `json:"label"`
	Server         string `json:"server"`
	Port           int    `json:"port"`
	SNI            string `json:"sni"`
	CertSHA256     string `json:"cert_sha256"`
	PSKHex         string `json:"psk_hex"`
	MinIdle        int    `json:"min_idle"`
	MaxIdle        int    `json:"max_idle"`
	IdleTimeoutSec int    `json:"idle_timeout_sec"`
	PaddingMin     int    `json:"padding_min"`
	PaddingMax     int    `json:"padding_max"`
	MinServerRev   string `json:"min_server_rev"`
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
// client document for an issued managed member without touching disk.
func BuildMemberClientJSON(host string, port int, sni, certSHA256, memberID, label, pskHex string) ([]byte, error) {
	if host == "" || port < 1 || port > 65535 || sni == "" || certSHA256 == "" || memberID == "" || label == "" {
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
				ID:             memberID,
				Label:          label,
				Server:         host,
				Port:           port,
				SNI:            strings.ToLower(strings.TrimSpace(sni)),
				CertSHA256:     strings.ToUpper(strings.TrimSpace(certSHA256)),
				PSKHex:         cleanPSKHex,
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
		return nil, err
	}
	return append(clientJSON, '\n'), nil
}
