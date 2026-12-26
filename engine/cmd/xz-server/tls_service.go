package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strings"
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
)

var (
	tlsHostRE   = regexp.MustCompile("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z][a-z0-9-]{0,62}$")
	tlsWanDevRE = regexp.MustCompile("^[a-zA-Z0-9._-]{1,32}$")
	tlsNodeIDRE = regexp.MustCompile("^[a-zA-Z0-9._-]{1,48}$")
)

type tlsInstallOpts struct {
	Host   netip.Addr
	Port   uint16
	SNI    string
	WanDev string
	NodeID string
	Label  string
}

func parseTLSInstall(args []string) (tlsInstallOpts, error) {
	var o tlsInstallOpts
	fs := flag.NewFlagSet("install-tls", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	hostStr := fs.String("host", "", "server public IPv4")
	portVal := fs.Int("port", 443, "TCP listen port (cannot be 22)")
	sni := fs.String("sni", "node-01.xingzhou.internal", "TLS SNI hostname")
	wanDev := fs.String("wan-dev", "enp1s0", "WAN device for fq telemetry")
	nodeID := fs.String("node-id", "node-01", "node id")
	label := fs.String("label", "Xingzhou Node 01 (TD-TLS-1)", "node display label")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return o, errors.New("usage: xz-server install-tls --host IPv4 [--port 443 --sni HOST --wan-dev DEV --node-id ID --label LABEL]")
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(*hostStr))
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.As4()[0] == 0 || ip.As4()[0] >= 224 {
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
	if !tlsWanDevRE.MatchString(cleanDev) {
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
	o.SNI = cleanSNI
	o.WanDev = cleanDev
	o.NodeID = cleanID
	o.Label = cleanLabel
	return o, nil
}

// renderTLSUnit generates the hardened systemd unit for xingzhou-tls.service.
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
}

func parseTLSRegistry(data []byte) (tlsRegistry, error) {
	var m tlsRegistry
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&m) != nil || d.Decode(new(any)) != io.EOF || m.Schema != 1 || !hexID.MatchString(m.ID) ||
		!m.Current.valid() || m.Port == 0 || m.Port == 22 || !tlsHostRE.MatchString(m.SNI) || !tlsWanDevRE.MatchString(m.WanDev) ||
		!hexHash.MatchString(m.CertHash) || !hexHash.MatchString(m.KeyHash) || !hexHash.MatchString(m.PSKHash) {
		return tlsRegistry{}, unsafeState
	}
	if m.UnitHash != digest([]byte(renderTLSUnit(m.Port, m.WanDev))) {
		return tlsRegistry{}, unsafeState
	}
	if m.Previous != nil && (!m.Previous.valid() || m.Previous.SHA256 == m.Current.SHA256) {
		return tlsRegistry{}, unsafeState
	}
	if m.Pending != nil && (!m.Pending.valid() || m.Pending.SHA256 == m.Current.SHA256) {
		return tlsRegistry{}, unsafeState
	}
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
	State      string
	ID         string
	Host       string
	Port       uint16
	SNI        string
	CertSHA256 string
	Version    string
	SHA256     string
	Active     bool
	Enabled    bool
	PID        int
}
