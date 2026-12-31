package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/xar2003/xingzhou-connect/engine/internal/tdtls"
)

const (
	tlsTitle        = "xingzhou-tls"
	tlsServiceName  = tlsTitle + ".service"
	tlsUnitPath     = "/etc/systemd/system/" + tlsServiceName
	tlsBootLink     = wantsDir + "/" + tlsServiceName
	tlsConfigDir    = "/etc/" + tlsTitle
	tlsImagesDir    = "/usr/local/lib/" + tlsTitle
	tlsServiceBin   = tlsImagesDir + "/xz-server"
	tlsRegistryPath = tlsConfigDir + "/managed.json"
	tlsCertPath     = tlsConfigDir + "/cert.pem"
	tlsKeyPath      = tlsConfigDir + "/key.pem"
	tlsPSKPath      = tlsConfigDir + "/psk.hex"
	tlsClientPath   = tlsConfigDir + "/tls-nodes.json"
	tlsMembersPath  = tlsConfigDir + "/members.json"
	tlsRealityPath  = tlsConfigDir + "/reality.json"
	tlsCtrlSockPath = "/run/" + tlsTitle + "/ctrl.sock"
	// DefaultRealitySNI is a real public TLS 1.3 + HTTP/2 site used as the
	// REALITY camouflage target when no valid public SNI is supplied.
	DefaultRealitySNI = "www.apple.com"
)

var (
	tlsHostRE        = regexp.MustCompile("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z][a-z0-9-]{0,62}$")
	tlsWanDevRE      = regexp.MustCompile("^[a-zA-Z0-9._-]{1,32}$")
	tlsNodeIDRE      = regexp.MustCompile("^[a-zA-Z0-9._-]{1,48}$")
	reservedDNSIP    = netip.MustParseAddr("1.1.1.1")
	reservedClientIP = netip.MustParseAddr("10.99.0.2")
)

type tlsInstallOpts struct {
	Host    netip.Addr
	Port    uint16
	SNI     string
	WanDev  string
	NodeID  string
	Label   string
	Reality bool
}

// fakeRealitySNI reports whether host is a private/non-public name that must
// never be used as a REALITY camouflage target.
func fakeRealitySNI(host string) bool {
	lower := strings.ToLower(strings.TrimSpace(host))
	if lower == "" || !tlsHostRE.MatchString(lower) {
		return true
	}
	for _, suffix := range []string{".internal", ".local", ".localhost", ".lan", ".home.arpa", ".invalid", ".test", ".example"} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return false
}

// realitySNIOrDefault returns host when it is a public hostname, otherwise the
// default REALITY camouflage target.
func realitySNIOrDefault(host string) string {
	if fakeRealitySNI(host) {
		return DefaultRealitySNI
	}
	return strings.ToLower(strings.TrimSpace(host))
}

// versionAtLeast compares dotted numeric release prefixes (e.g. 0.9.7).
func versionAtLeast(v, min string) bool {
	parse := func(s string) [3]int {
		var out [3]int
		parts := strings.SplitN(s, ".", 4)
		for i := 0; i < 3 && i < len(parts); i++ {
			digits := parts[i]
			for j := 0; j < len(digits); j++ {
				if digits[j] < '0' || digits[j] > '9' {
					digits = digits[:j]
					break
				}
			}
			n, _ := strconv.Atoi(digits)
			out[i] = n
		}
		return out
	}
	a, b := parse(v), parse(min)
	for i := 0; i < 3; i++ {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return true
}

func validTLSHost(ip netip.Addr) bool {
	if !ip.IsValid() || !ip.Is4() || !ip.IsGlobalUnicast() {
		return false
	}
	b := ip.As4()
	if b[0] == 0 || b[0] >= 224 {
		return false
	}
	return ip != reservedDNSIP && ip != reservedClientIP
}

func parseTLSInstall(args []string) (tlsInstallOpts, error) {
	var o tlsInstallOpts
	fs := flag.NewFlagSet("install-tls", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	hostStr := fs.String("host", "", "server IPv4")
	portVal := fs.Int("port", 443, "TCP listen port (cannot be 22)")
	sni := fs.String("sni", DefaultRealitySNI, "TLS SNI hostname (REALITY camouflage target)")
	wanDev := fs.String("wan-dev", "auto", "WAN device for fq telemetry (auto or interface name)")
	nodeID := fs.String("node-id", "node-01", "node id")
	label := fs.String("label", "Xingzhou Node 01 (TD-TLS-1)", "node display label")
	reality := fs.Bool("reality", true, "deploy XTLS REALITY camouflage (default) instead of legacy pinned self-signed TLS")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return o, errors.New("usage: xz-server plan-tls|install-tls --host IPv4 [--port 443 --sni HOST --wan-dev auto|DEV --node-id ID --label LABEL --reality=true|false]")
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(*hostStr))
	if err != nil || !validTLSHost(ip) {
		return o, errors.New("invalid --host IPv4 address")
	}
	if *portVal < 1 || *portVal > 65535 || *portVal == 22 {
		return o, errors.New("invalid --port (must be 1..65535 and never 22)")
	}
	cleanSNI := strings.ToLower(strings.TrimSpace(*sni))
	if len(cleanSNI) == 0 || len(cleanSNI) > 253 || !tlsHostRE.MatchString(cleanSNI) {
		return o, errors.New("invalid --sni hostname")
	}
	cleanDev := strings.TrimSpace(*wanDev)
	if cleanDev != "auto" && (!tlsWanDevRE.MatchString(cleanDev) || cleanDev[0] == '-') {
		return o, errors.New("invalid --wan-dev interface name")
	}
	cleanID := strings.TrimSpace(*nodeID)
	if !tlsNodeIDRE.MatchString(cleanID) {
		return o, errors.New("invalid --node-id")
	}
	cleanLabel := strings.TrimSpace(*label)
	if len(cleanLabel) == 0 || len(cleanLabel) > 80 || strings.ContainsAny(cleanLabel, "\r\n\x00") {
		return o, errors.New("invalid --label")
	}
	o.Host = ip
	o.Port = uint16(*portVal)
	o.Reality = *reality
	if o.Reality {
		cleanSNI = realitySNIOrDefault(cleanSNI)
	}
	o.SNI = cleanSNI
	o.WanDev = cleanDev
	o.NodeID = cleanID
	o.Label = cleanLabel
	return o, nil
}

// parseEnableReality parses `enable-reality-tls --expect STAMP [--sni HOST]`.
func parseEnableReality(a []string) (string, string, error) {
	if len(a) != 3 && len(a) != 5 {
		return "", "", usage
	}
	if a[0] != "enable-reality-tls" || a[1] != "--expect" || !hexID.MatchString(a[2]) {
		return "", "", usage
	}
	sni := DefaultRealitySNI
	if len(a) == 5 {
		if a[3] != "--sni" {
			return "", "", usage
		}
		clean := strings.ToLower(strings.TrimSpace(a[4]))
		if len(clean) > 253 || fakeRealitySNI(clean) {
			return "", "", errors.New("INVALID_REALITY_SNI: use a real public TLS 1.3 hostname such as www.apple.com")
		}
		sni = clean
	}
	return a[2], sni, nil
}

func parseTLSChange(a []string) (string, string, error) {
	if len(a) == 0 {
		return "", "", usage
	}
	if a[0] == "rollback-tls" && len(a) == 1 {
		return "", "", nil
	}
	if len(a) < 3 || a[1] != "--expect" || !hexID.MatchString(a[2]) {
		return "", "", usage
	}
	switch a[0] {
	case "ack-tls":
		if len(a) == 5 && a[3] == "--receipt" && hexHash.MatchString(a[4]) {
			return a[2], a[4], nil
		}
	case "claim-tls", "restart-tls", "upgrade-tls", "rollback-tls", "uninstall-tls":
		if len(a) == 3 {
			return a[2], "", nil
		}
	}
	return "", "", usage
}

// renderTLSUnitV1 preserves the exact 0.5.0/0.6.0 systemd unit template byte-for-byte
// so existing deployments pass verification and upgrade or roll back cleanly.
func renderTLSUnitV1(port uint16, wanDev string) string {
	caps := ""
	if port < 1024 {
		caps = "CAP_NET_BIND_SERVICE"
	}
	return fmt.Sprintf(`[Unit]
Description=Xingzhou Connect AnyTLS (TD-TLS-1) gateway
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
NotifyAccess=main
DynamicUser=yes
LoadCredential=cert.pem:%s
LoadCredential=key.pem:%s
LoadCredential=psk.hex:%s
ExecStart=%s serve-tls --listen :%d --wan-dev %s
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
CapabilityBoundingSet=%s
AmbientCapabilities=%s
UMask=0077
LimitNOFILE=16384
LimitCORE=0

[Install]
WantedBy=multi-user.target
`, tlsCertPath, tlsKeyPath, tlsPSKPath, tlsServiceBin, port, wanDev, caps, caps)
}

// renderTLSUnit generates the hardened v2 (0.7.0) systemd unit for xingzhou-tls.service.
// It is strictly isolated from SSH (port 22) and xingzhou-connect.service (WG/AWG).
func renderTLSUnit(port uint16, wanDev string) string {
	caps := ""
	if port < 1024 {
		caps = "CAP_NET_BIND_SERVICE"
	}
	return fmt.Sprintf(`[Unit]
Description=Xingzhou Connect AnyTLS (TD-TLS-1) gateway
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
NotifyAccess=main
DynamicUser=yes
LoadCredential=cert.pem:%s
LoadCredential=key.pem:%s
LoadCredential=psk.hex:%s
LoadCredential=members.json:%s
RuntimeDirectory=xingzhou-tls
RuntimeDirectoryMode=0700
ExecStart=%s serve-tls --listen :%d --wan-dev %s --ctrl-sock %s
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
CapabilityBoundingSet=%s
AmbientCapabilities=%s
UMask=0077
LimitNOFILE=16384
LimitCORE=0

[Install]
WantedBy=multi-user.target
`, tlsCertPath, tlsKeyPath, tlsPSKPath, tlsMembersPath, tlsServiceBin, port, wanDev, tlsCtrlSockPath, caps, caps)
}

// renderTLSUnitV3 (0.9.7) adds the REALITY credential to the hardened v2 unit.
func renderTLSUnitV3(port uint16, wanDev string) string {
	v2 := renderTLSUnit(port, wanDev)
	anchor := "LoadCredential=members.json:" + tlsMembersPath + "\n"
	return strings.Replace(v2, anchor, anchor+"LoadCredential=reality.json:"+tlsRealityPath+"\n", 1)
}

// Verify live process privilege restrictions for xingzhou-tls.service.
// Privileged ports (< 1024) allow CAP_NET_BIND_SERVICE (bit 10) and nothing else;
// unprivileged ports (>= 1024) require strictly zero effective capabilities.
func restrictedTLSService(procStatus []byte, port uint16) bool {
	if port == 0 {
		return false
	}
	var nonroot, capsOK, noGain bool
	for _, row := range strings.Split(string(procStatus), "\n") {
		f := strings.Fields(row)
		if len(f) == 0 {
			continue
		}
		switch f[0] {
		case "Uid:":
			nonroot = false
			if len(f) == 5 && f[1] == f[2] && f[1] == f[3] && f[1] == f[4] {
				uid, err := strconv.ParseUint(f[1], 10, 32)
				nonroot = err == nil && uid > 0
			}
		case "CapEff:":
			capsOK = false
			if len(f) == 2 && len(f[1]) > 0 {
				capEff, err := strconv.ParseUint(f[1], 16, 64)
				if err == nil {
					if port < 1024 {
						capsOK = capEff == 0 || capEff == (1<<10)
					} else {
						capsOK = capEff == 0
					}
				}
			}
		case "NoNewPrivs:":
			noGain = len(f) == 2 && f[1] == "1"
		}
	}
	return nonroot && capsOK && noGain
}

// certFingerprintFromPEM computes the uppercase SHA-256 hex digest of the first
// PEM CERTIFICATE block's DER bytes, matching tdtls.GenerateConfig byte-for-byte.
func certFingerprintFromPEM(certPEM []byte) (string, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Bytes) == 0 {
		return "", unsafeState
	}
	sum := sha256.Sum256(block.Bytes)
	return strings.ToUpper(hex.EncodeToString(sum[:])), nil
}

// parseDefaultRouteDev parses Linux /proc/net/route and returns the first UP
// default-route non-loopback interface name, or "enp1s0" if none is found.
func parseDefaultRouteDev(procNetRoute []byte) string {
	for _, line := range strings.Split(string(procNetRoute), "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || f[1] != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(f[3], 16, 32)
		if err != nil || flags&0x1 == 0 {
			continue
		}
		dev := f[0]
		if dev == "lo" || dev == "auto" || dev[0] == '-' || !tlsWanDevRE.MatchString(dev) {
			continue
		}
		return dev
	}
	return "enp1s0"
}

type tlsRegistry struct {
	Schema            int
	ID                string
	Host              string
	Port              uint16
	SNI               string
	WanDev            string
	Current           image
	Previous, Pending *image
	CertHash          string
	KeyHash           string
	PSKHash           string
	UnitHash          string
	ClientHash        string `json:",omitempty"`
	MembersHash       string `json:",omitempty"`
	PreviousUnitHash  string `json:",omitempty"`
	PendingUnitHash   string `json:",omitempty"`
	RealityHash       string `json:",omitempty"`
	RealityPublicKey  string `json:",omitempty"`
	RealityShortID    string `json:",omitempty"`
}

func (m tlsRegistry) isReality() bool { return m.RealityHash != "" }

func (m tlsRegistry) stamp() string {
	raw, _ := json.Marshal(m)
	return digest(raw)[:32]
}

func (m tlsRegistry) expectedUnitHash() string {
	if m.isReality() {
		return digest([]byte(renderTLSUnitV3(m.Port, m.WanDev)))
	}
	return digest([]byte(renderTLSUnit(m.Port, m.WanDev)))
}

func (m tlsRegistry) unitBodyForHash(hash string) (string, bool) {
	if m.isReality() {
		v3 := renderTLSUnitV3(m.Port, m.WanDev)
		if digest([]byte(v3)) == hash {
			return v3, true
		}
	}
	v2 := renderTLSUnit(m.Port, m.WanDev)
	if digest([]byte(v2)) == hash {
		return v2, true
	}
	v1 := renderTLSUnitV1(m.Port, m.WanDev)
	if digest([]byte(v1)) == hash {
		return v1, true
	}
	return "", false
}

func (m tlsRegistry) isV1UnitHash(hash string) bool {
	return hash == digest([]byte(renderTLSUnitV1(m.Port, m.WanDev)))
}

func (m tlsRegistry) isV2UnitHash(hash string) bool {
	return hash == digest([]byte(renderTLSUnit(m.Port, m.WanDev)))
}

func (m tlsRegistry) isV3UnitHash(hash string) bool {
	return hash == digest([]byte(renderTLSUnitV3(m.Port, m.WanDev)))
}

// supportsMembersUnit reports whether hash is a unit (v2 or v3) that loads members.json.
func (m tlsRegistry) supportsMembersUnit(hash string) bool {
	return m.isV2UnitHash(hash) || (m.isReality() && m.isV3UnitHash(hash))
}

func (m tlsRegistry) isKnownUnitHash(hash string) bool {
	_, ok := m.unitBodyForHash(hash)
	return ok
}

func (m tlsRegistry) effectivePreviousUnitHash() string {
	if m.PreviousUnitHash != "" {
		return m.PreviousUnitHash
	}
	return m.UnitHash
}

func (m tlsRegistry) effectivePendingUnitHash() string {
	if m.PendingUnitHash != "" {
		return m.PendingUnitHash
	}
	return m.UnitHash
}

func (m tlsRegistry) acceptsUnitHash(hash string) bool {
	if !m.isKnownUnitHash(hash) {
		return false
	}
	if hash == m.UnitHash {
		return true
	}
	return m.Pending != nil && m.PendingUnitHash != "" && hash == m.PendingUnitHash
}

func parseTLSRegistry(data []byte) (tlsRegistry, error) {
	var m tlsRegistry
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&m) != nil || d.Decode(new(any)) != io.EOF || m.Schema != 1 || !hexID.MatchString(m.ID) ||
		!m.Current.valid() || m.Port == 0 || m.Port == 22 ||
		len(m.SNI) == 0 || len(m.SNI) > 253 || !tlsHostRE.MatchString(m.SNI) ||
		!tlsWanDevRE.MatchString(m.WanDev) || m.WanDev == "auto" || m.WanDev[0] == '-' ||
		!hexHash.MatchString(m.CertHash) || !hexHash.MatchString(m.KeyHash) || !hexHash.MatchString(m.PSKHash) ||
		(m.ClientHash != "" && !hexHash.MatchString(m.ClientHash)) ||
		(m.MembersHash != "" && !hexHash.MatchString(m.MembersHash)) {
		return tlsRegistry{}, unsafeState
	}
	if m.RealityHash != "" {
		if !hexHash.MatchString(m.RealityHash) || len(m.RealityPublicKey) != 43 ||
			len(m.RealityShortID) < 1 || len(m.RealityShortID) > 16 || fakeRealitySNI(m.SNI) || m.MembersHash == "" {
			return tlsRegistry{}, unsafeState
		}
		if _, err := tdtls.ParseRealityKey(m.RealityPublicKey); err != nil {
			return tlsRegistry{}, unsafeState
		}
		if _, err := tdtls.ParseRealityShortID(m.RealityShortID); err != nil {
			return tlsRegistry{}, unsafeState
		}
	} else if m.RealityPublicKey != "" || m.RealityShortID != "" {
		return tlsRegistry{}, unsafeState
	}
	ip, err := netip.ParseAddr(m.Host)
	if err != nil || !validTLSHost(ip) || ip.String() != m.Host {
		return tlsRegistry{}, unsafeState
	}
	if !m.isKnownUnitHash(m.UnitHash) {
		return tlsRegistry{}, unsafeState
	}
	if m.isV1UnitHash(m.UnitHash) && m.Pending == nil && m.MembersHash != "" {
		return tlsRegistry{}, unsafeState
	}
	if m.Previous == nil && m.PreviousUnitHash != "" || m.Pending == nil && m.PendingUnitHash != "" {
		return tlsRegistry{}, unsafeState
	}
	if m.Previous != nil {
		if !m.Previous.valid() || m.Previous.SHA256 == m.Current.SHA256 {
			return tlsRegistry{}, unsafeState
		}
		if m.PreviousUnitHash != "" && !m.isKnownUnitHash(m.PreviousUnitHash) {
			return tlsRegistry{}, unsafeState
		}
	}
	if m.Pending != nil {
		if !m.Pending.valid() || m.Pending.SHA256 == m.Current.SHA256 ||
			m.Previous != nil && m.Previous.SHA256 == m.Pending.SHA256 && *m.Previous != *m.Pending {
			return tlsRegistry{}, unsafeState
		}
		if m.PendingUnitHash != "" && !m.isKnownUnitHash(m.PendingUnitHash) {
			return tlsRegistry{}, unsafeState
		}
	}
	return m, nil
}

func (m tlsRegistry) beginUpgrade(candidate image, targetUnitHash string) (tlsRegistry, error) {
	if m.Pending != nil || !candidate.valid() || candidate.SHA256 == m.Current.SHA256 || !m.isKnownUnitHash(targetUnitHash) {
		return m, unsafeState
	}
	c := candidate
	m.Pending = &c
	if targetUnitHash != m.UnitHash {
		m.PendingUnitHash = targetUnitHash
	} else {
		m.PendingUnitHash = ""
	}
	return m, nil
}

func (m tlsRegistry) beginRollback() (tlsRegistry, error) {
	if m.Pending != nil || m.Previous == nil {
		return m, unsafeState
	}
	return m.beginUpgrade(*m.Previous, m.effectivePreviousUnitHash())
}

func (m tlsRegistry) abortPending() (tlsRegistry, error) {
	if m.Pending == nil {
		return m, unsafeState
	}
	m.Pending = nil
	m.PendingUnitHash = ""
	return m, nil
}

func (m tlsRegistry) commit() (tlsRegistry, error) {
	if m.Pending == nil || !m.Pending.valid() || m.Pending.SHA256 == m.Current.SHA256 {
		return m, unsafeState
	}
	nextUnit := m.effectivePendingUnitHash()
	if !m.isKnownUnitHash(nextUnit) {
		return m, unsafeState
	}
	old := m.Current
	oldUnit := m.UnitHash
	m.Current = *m.Pending
	m.Previous = &old
	m.UnitHash = nextUnit
	if oldUnit != nextUnit {
		m.PreviousUnitHash = oldUnit
	} else {
		m.PreviousUnitHash = ""
	}
	m.Pending = nil
	m.PendingUnitHash = ""
	return m, nil
}

func (m tlsRegistry) images() map[string]image {
	r := map[string]image{m.Current.filename(): m.Current}
	for _, i := range []*image{m.Previous, m.Pending} {
		if i != nil {
			r[i.filename()] = *i
		}
	}
	return r
}

type tlsReport struct {
	State        string
	ID           string `json:",omitempty"`
	Stamp        string `json:",omitempty"`
	Mode         string `json:",omitempty"`
	Host         string `json:",omitempty"`
	Source       string `json:",omitempty"`
	Version      string `json:",omitempty"`
	SHA256       string `json:",omitempty"`
	Previous     string `json:",omitempty"`
	PreviousHash string `json:",omitempty"`
	SNI          string `json:",omitempty"`
	CertSHA256   string `json:",omitempty"`
	WanDev       string `json:",omitempty"`
	Port         uint16 `json:",omitempty"`
	PID          int    `json:",omitempty"`
	Active       bool   `json:",omitempty"`
	Enabled      bool   `json:",omitempty"`
	CanClaim        bool   `json:",omitempty"`
	Recoverable     bool   `json:",omitempty"`
	BbrEnabled            bool   `json:",omitempty"`
	SupportsMembers       bool   `json:",omitempty"`
	SupportsSubscriptions bool   `json:",omitempty"`
	ActiveMembers         int    `json:",omitempty"`
	MaxMembers            int    `json:",omitempty"`
	RealityPublicKey      string `json:",omitempty"`
	RealityShortID        string `json:",omitempty"`
	SupportsReality       bool   `json:",omitempty"`
}

func printTLSReport(r tlsReport) error { return json.NewEncoder(os.Stdout).Encode(r) }
