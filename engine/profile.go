// Typed configuration boundary. No sing-box JSON, executable names, scripts or
// paths can be supplied to the elevated engine.
package main

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"golang.org/x/crypto/ssh"
	"io"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const version = "0.5.0"
const maxConfig = 512 << 10

var invalid = errors.New("invalid profile")

type routeRule struct {
	Match  string
	Via    string
	Suffix bool
}
type profile struct {
	Mode, Host                                        string
	Port                                              int
	Address, DNS, PrivateKey, PublicKey, PresharedKey string
	MTU, Keepalive                                    int
	Parameters                                        map[string]string
	User, HostKey, SSHKey                             string
	TlsSni, TlsCertSha256, TlsPskHex                  string
	TlsMinIdle, TlsMaxIdle, TlsIdleTimeoutSec         int
	TlsPaddingMin, TlsPaddingMax                      int
	Uplink, Source                                    string
	Index                                             int
	Apps, Sites                                       []routeRule
	Default                                           string
}

func readProfile(b []byte) (profile, error) {
	var p profile
	if len(b) > maxConfig || len(b) < 2 {
		return p, invalid
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || d.Decode(&struct{}{}) != io.EOF {
		return profile{}, invalid
	}
	return p, p.validate()
}

func validAddress(v string) bool {
	ip, e := netip.ParseAddr(v)
	return e == nil && ip.Is4() && ip.IsGlobalUnicast() && ip.As4()[0] != 0 && ip.As4()[0] < 224
}
func key(v string) ([]byte, error) {
	b, e := base64.StdEncoding.Strict().DecodeString(v)
	if e != nil || len(b) != 32 || len(v) != 44 || bytes.Equal(b, make([]byte, 32)) {
		return nil, invalid
	}
	return b, nil
}

var username = regexp.MustCompile("^[a-z_][a-z0-9_-]{0,31}$")
var paramName = regexp.MustCompile("^(jc|jmin|jmax|s[1-4]|h[1-4]|i[1-5])$")
var numRange = regexp.MustCompile("^[0-9]{1,10}(-[0-9]{1,10})?$")
var process = regexp.MustCompile("(?i)^[^:*?\"<>/|\\\\\\x00-\\x1f]{1,160}\\.exe$")
var domain = regexp.MustCompile("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z][a-z0-9-]{0,62}$")
var upperHex64 = regexp.MustCompile("^[0-9A-F]{64}$")
var hex64 = regexp.MustCompile("^[0-9a-fA-F]{64}$")

func validCPS(v string) bool {
	if len(v) == 0 || len(v) > 1024 || strings.TrimSpace(v) == "" {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] > 0x7e {
			return false
		}
	}
	return true
}

func (p profile) validate() error {
	if p.Mode != flavor || p.Port < 1 || p.Port > 65535 || !validAddress(p.Host) {
		return invalid
	}
	if p.Default != "proxy" && p.Default != "direct" {
		return invalid
	}
	if len(p.Apps) > 256 || len(p.Sites) > 512 {
		return invalid
	}
	for list, items := range [][]routeRule{p.Apps, p.Sites} {
		seen := make(map[string]bool)
		for _, r := range items {
			s := strings.ToLower(r.Match)
			if seen[s] || len(s) > 253 || (r.Via != "proxy" && r.Via != "direct" && r.Via != "deny" && !(list == 0 && r.Via == "web")) {
				return invalid
			}
			if list == 0 && (!process.MatchString(s) || r.Suffix) || list == 1 && !domain.MatchString(s) {
				return invalid
			}
			seen[s] = true
		}
	}
	if len(p.Uplink) > 256 || strings.ContainsAny(p.Uplink, "\r\n\x00") || p.Index < 0 {
		return invalid
	}
	if p.Mode == "tls" {
		if p.Address != "" || p.PrivateKey != "" || p.PublicKey != "" || p.PresharedKey != "" ||
			len(p.Parameters) > 0 || p.User != "" || p.HostKey != "" || p.SSHKey != "" {
			return invalid
		}
		if len(p.TlsSni) == 0 || len(p.TlsSni) > 253 || !domain.MatchString(strings.ToLower(p.TlsSni)) {
			return invalid
		}
		if !upperHex64.MatchString(p.TlsCertSha256) || !hex64.MatchString(p.TlsPskHex) {
			return invalid
		}
		psk, e := hex.DecodeString(p.TlsPskHex)
		if e != nil || len(psk) != 32 || bytes.Equal(psk, make([]byte, 32)) {
			clear(psk)
			return invalid
		}
		clear(psk)
		if p.TlsMinIdle < 0 || p.TlsMinIdle > 16 || p.TlsMaxIdle < 1 || p.TlsMaxIdle > 32 || p.TlsMinIdle > p.TlsMaxIdle {
			return invalid
		}
		if p.TlsIdleTimeoutSec < 15 || p.TlsIdleTimeoutSec > 600 {
			return invalid
		}
		if p.TlsPaddingMin < 0 || p.TlsPaddingMin > 1024 || p.TlsPaddingMax < 0 || p.TlsPaddingMax > 1024 || p.TlsPaddingMin > p.TlsPaddingMax {
			return invalid
		}
		return nil
	}
	if p.TlsSni != "" || p.TlsCertSha256 != "" || p.TlsPskHex != "" {
		return invalid
	}
	if p.Mode == "tcp" {
		if !username.MatchString(p.User) || p.User == "root" || len(p.SSHKey) > 32768 || len(p.HostKey) > 512 ||
			p.PrivateKey != "" || p.PublicKey != "" || p.PresharedKey != "" || p.Address != "" || len(p.Parameters) > 0 {
			return invalid
		}
		if _, e := ssh.ParsePrivateKey([]byte(p.SSHKey)); e != nil {
			return invalid
		}
		k, _, opts, tail, e := ssh.ParseAuthorizedKey([]byte(p.HostKey))
		if e != nil || len(opts) > 0 || len(tail) > 0 || k.Type() != ssh.KeyAlgoED25519 ||
			strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) != p.HostKey {
			return invalid
		}
		return nil
	}
	if p.User != "" || p.HostKey != "" || p.SSHKey != "" || !validAddress(p.Address) || !validAddress(p.DNS) ||
		p.MTU < 1280 || p.MTU > 1420 || p.Keepalive < 0 || p.Keepalive > 65535 {
		return invalid
	}
	secret, e := key(p.PrivateKey)
	if e != nil {
		return invalid
	}
	defer clear(secret)
	pub, e := key(p.PublicKey)
	if e != nil {
		return invalid
	}
	sk, e := ecdh.X25519().NewPrivateKey(secret)
	if e != nil || bytes.Equal(sk.PublicKey().Bytes(), pub) {
		return invalid
	}
	if p.PresharedKey != "" {
		if _, e = key(p.PresharedKey); e != nil {
			return invalid
		}
	}
	if p.Mode == "wg" && len(p.Parameters) != 0 || p.Mode == "awg" && len(p.Parameters) == 0 {
		return invalid
	}
	for name, v := range p.Parameters {
		if !paramName.MatchString(name) {
			return invalid
		}
		if name[0] == 'i' {
			if !validCPS(v) {
				return invalid
			}
			continue
		}
		if !numRange.MatchString(v) {
			return invalid
		}
		parts := strings.Split(v, "-")
		var prev uint64
		for i, part := range parts {
			n, e := strconv.ParseUint(part, 10, 32)
			if e != nil || i > 0 && (n < prev || name[0] != 'h') || name[0] != 'h' && n > 1400 || name == "jc" && n > 128 {
				return invalid
			}
			prev = n
		}
	}
	return nil
}

// Require a live, non-loopback IPv4 uplink whose actual address still matches
// the one selected before requesting elevation. Offline checks skip all I/O.
func (p profile) verifyUplink() error {
	iface, e := net.InterfaceByIndex(p.Index)
	if e != nil || p.Index < 1 || iface.Name != p.Uplink || iface.Flags&net.FlagUp == 0 ||
		iface.Flags&net.FlagLoopback != 0 || !validAddress(p.Source) {
		return invalid
	}
	addrs, e := iface.Addrs()
	if e != nil {
		return invalid
	}
	for _, a := range addrs {
		ip, _, _ := net.ParseCIDR(a.String())
		if ip.String() == p.Source {
			return nil
		}
	}
	return invalid
}

type obj = map[string]any

func decision(r obj, via string) obj {
	if via == "deny" {
		r["action"] = "reject"
	} else {
		r["action"] = "route"
		r["outbound"] = via
	}
	return r
}
func (p profile) tunMTU() int {
	if p.Mode != "tcp" && p.Mode != "tls" && p.MTU > 0 && p.MTU < 1380 {
		return p.MTU
	}
	return 1380
}

func (p profile) routes() []obj {
	rules := []obj{
		{"ip_version": 6, "action": "reject"},
		{"port": 53, "action": "hijack-dns"},
		{"ip_cidr": nonUnicastV4CIDRs, "action": "reject"},
		{"ip_cidr": privateV4CIDRs, "action": "route", "outbound": "lan-direct"},
	}
	web := []string{}
	for _, a := range p.Apps {
		pattern := "(?i)(^|[\\\\/])" + regexp.QuoteMeta(a.Match) + "$"
		if a.Via == "web" {
			web = append(web, pattern)
			continue
		}
		if p.Mode == "tcp" && a.Via == "proxy" {
			rules = append(rules, decision(obj{"process_path_regex": []string{pattern}, "network": "udp"}, "deny"))
		}
		rules = append(rules, decision(obj{"process_path_regex": []string{pattern}}, a.Via))
	}
	if len(web) > 0 {
		rules = append(rules, obj{"process_path_regex": web, "port": []int{80, 443, 8080, 8443}, "action": "sniff", "sniffer": []string{"http", "tls", "quic"}, "timeout": "350ms"})
		sites := append([]routeRule{}, p.Sites...)
		sort.SliceStable(sites, func(i, j int) bool { return len(sites[i].Match) > len(sites[j].Match) })
		for _, s := range sites {
			k := "domain"
			if s.Suffix {
				k = "domain_suffix"
			}
			if p.Mode == "tcp" && s.Via == "proxy" {
				rules = append(rules, decision(obj{"process_path_regex": web, k: []string{strings.ToLower(s.Match)}, "network": "udp"}, "deny"))
			}
			rules = append(rules, decision(obj{"process_path_regex": web, k: []string{strings.ToLower(s.Match)}}, s.Via))
		}
		rules = append(rules, decision(obj{"process_path_regex": web}, "choices"))
	}
	// Never route an unsupported datagram out of an SSH-only tunnel.
	if p.Mode == "tcp" && p.Default == "proxy" {
		rules = append(rules, decision(obj{"network": "udp"}, "deny"))
	}
	return rules
}
