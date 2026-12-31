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

const version = "0.9.7"
const maxConfig = 512 << 10

var invalid = errors.New("invalid profile")

type routeRule struct {
	Match  string
	Via    string
	Suffix bool
}

type secondaryTLSProfile struct {
	Host              string
	Port              int
	TlsSni            string
	TlsCertSha256     string
	TlsPskHex           string
	TlsRealityPublicKey string
	TlsRealityShortId   string
	TlsMinIdle        int
	TlsMaxIdle        int
	TlsIdleTimeoutSec int
	TlsPaddingMin     int
	TlsPaddingMax     int
}

type profile struct {
	Mode, Host                                        string
	Port                                              int
	Address, DNS, PrivateKey, PublicKey, PresharedKey string
	MTU, Keepalive                                    int
	Parameters                                        map[string]string
	User, HostKey, SSHKey                             string
	TlsSni, TlsCertSha256, TlsPskHex                  string
	TlsRealityPublicKey, TlsRealityShortId            string
	TlsMinIdle, TlsMaxIdle, TlsIdleTimeoutSec         int
	TlsPaddingMin, TlsPaddingMax                      int
	Secondary                                         *secondaryTLSProfile
	Uplink, Source                                    string
	DirectDNS                                         string
	Index                                             int
	Apps, Sites                                       []routeRule
	Default                                           string
}

func (p profile) hasSecondary() bool {
	return p.Mode == "tls" && p.Secondary != nil
}

func (p profile) effectiveVia(via string) string {
	if via == "secondary" && !p.hasSecondary() {
		return "proxy"
	}
	return via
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

var disallowedDirectDNSPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.30.255.4/30"),
	netip.MustParsePrefix("172.31.254.0/30"),
	netip.MustParsePrefix("224.0.0.0/4"),
}

func validDirectDNS(v string) bool {
	if !validAddress(v) {
		return false
	}
	ip := netip.MustParseAddr(v)
	for _, prefix := range disallowedDirectDNSPrefixes {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

var protectedProxySuffixes = []string{
	"openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com", "chat.com",
	"claude.ai", "anthropic.com",
	"google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "antigravity.google",
	"github.com", "githubusercontent.com",
	"youtube.com", "googlevideo.com", "ytimg.com",
	"x.com", "twitter.com", "twimg.com",
	"telegram.org", "t.me",
	"discord.com", "discordapp.com",
	"reddit.com", "wikipedia.org",
	"cursor.sh", "cursor.com", "perplexity.ai", "huggingface.co",
	"cloudflare.com", "vercel.com", "supabase.com",
}

var domesticDirectSuffixes = []string{
	"cn",
	"bilibili.com", "hdslb.com", "bilivideo.com", "bilivideo.cn", "biliapi.net", "biliapi.com",
	"baidu.com", "bdstatic.com", "bcebos.com",
	"jd.com", "360buyimg.com",
	"taobao.com", "tmall.com", "alicdn.com", "aliyuncs.com", "aliyun.com",
	"douyin.com", "douyinvod.com", "douyinpic.com", "byteimg.com", "bytedance.com", "snssdk.com",
	"xiaohongshu.com", "xhscdn.com",
	"zhihu.com", "zhimg.com",
	"qq.com", "gtimg.com", "weixin.qq.com", "wx.qq.com", "wechat.com", "weixin.com",
	"163.com", "126.net",
	"weibo.com", "weibocdn.com",
	"csdn.net",
	"dingtalk.com",
	"deepseek.com",
	"speedtest.cn",
	"npmmirror.com",
	"mirrors.tuna.tsinghua.edu.cn", "mirrors.ustc.edu.cn", "mirrors.huaweicloud.com", "mirrors.cloud.tencent.com",
	"volcengine.com", "volccdn.com", "volces.com", "volcengineapi.com", "volctraffic.com",
	"bytegoofy.com", "bytednsdoc.com", "bytedns1.com", "yhgfb-cn-static.com", "gcloudcache.com",
	"feishu.cn", "larkoffice.com",
	"myqcloud.com", "tencent.com", "huaweicloud.com",
	"doubao.com", "moonshot.cn",
}

var directAppDomainSeeds = map[string][]string{
	"weixin.exe":      {"weixin.qq.com", "wx.qq.com", "wechat.com", "weixin.com", "qpic.cn", "qq.com"},
	"wechat.exe":      {"weixin.qq.com", "wx.qq.com", "wechat.com", "weixin.com", "qpic.cn", "qq.com"},
	"weixinext.exe":   {"weixin.qq.com", "wx.qq.com", "wechat.com", "weixin.com", "qpic.cn", "qq.com"},
	"wechatappex.exe": {"weixin.qq.com", "wx.qq.com", "wechat.com", "weixin.com", "qpic.cn", "qq.com"},
	"qq.exe":          {"qq.com", "gtimg.com", "qpic.cn"},
	"qqlive.exe":      {"v.qq.com", "video.qq.com", "video.gtimg.com", "qq.com"},
	"wemeetapp.exe":   {"meeting.tencent.com", "meeting.qq.com", "wemeet.qq.com"},
	"wemeet.exe":      {"meeting.tencent.com", "meeting.qq.com", "wemeet.qq.com"},
	"dingtalk.exe":    {"dingtalk.com", "dingtalk.cn", "alicdn.com"},
}

var pairedDirectSiteCDNs = map[string][]string{
	"bilibili.com":    {"hdslb.com", "bilivideo.com", "bilivideo.cn", "biliapi.net"},
	"taobao.com":      {"alicdn.com"},
	"tmall.com":       {"alicdn.com"},
	"jd.com":          {"360buyimg.com"},
	"douyin.com":      {"douyinvod.com", "douyinpic.com", "byteimg.com"},
	"xiaohongshu.com": {"xhscdn.com"},
	"zhihu.com":       {"zhimg.com"},
	"baidu.com":       {"bdstatic.com"},
	"volcengine.com":  {"volccdn.com", "volces.com", "volcengineapi.com", "volctraffic.com", "bytegoofy.com", "bytednsdoc.com", "bytedns1.com", "yhgfb-cn-static.com", "gcloudcache.com", "byteimg.com"},
	"feishu.cn":       {"larkoffice.com", "byteimg.com", "bytednsdoc.com", "bytegoofy.com"},
	"aliyun.com":      {"aliyuncs.com", "alicdn.com"},
}

func (p profile) wantsDirectDNS(useDirectDNS bool) bool {
	if !useDirectDNS {
		return false
	}
	if p.Default == "direct" {
		return true
	}
	for _, a := range p.Apps {
		if a.Via == "direct" || a.Via == "web" {
			return true
		}
	}
	for _, s := range p.Sites {
		if s.Via == "direct" {
			return true
		}
	}
	return false
}

func (p profile) dnsRules(useDirectDNS bool) []obj {
	rules := []obj{
		{"domain_suffix": []string{"localhost", "home.arpa", "local", "lan", "in-addr.arpa", "ip6.arpa"}, "action": "route", "server": "lan-dns"},
		{"domain_regex": []string{`^[^.]+\.?$`}, "action": "route", "server": "lan-dns"},
	}
	hasSecondary := p.hasSecondary()
	if !useDirectDNS && !hasSecondary {
		return rules
	}

	sites := make([]routeRule, 0, len(p.Sites))
	for _, s := range p.Sites {
		if s.Via == "deny" {
			continue
		}
		sites = append(sites, s)
	}
	sort.SliceStable(sites, func(i, j int) bool {
		if len(sites[i].Match) != len(sites[j].Match) {
			return len(sites[i].Match) > len(sites[j].Match)
		}
		return !sites[i].Suffix && sites[j].Suffix
	})
	for _, s := range sites {
		key := "domain"
		if s.Suffix {
			key = "domain_suffix"
		}
		targetServer := "private-dns"
		switch p.effectiveVia(s.Via) {
		case "secondary":
			targetServer = "secondary-dns"
		case "direct":
			if useDirectDNS {
				targetServer = "direct-dns"
			}
		}
		rules = append(rules, obj{key: []string{strings.ToLower(s.Match)}, "action": "route", "server": targetServer})
	}

	if !useDirectDNS {
		return rules
	}

	rules = append(rules, obj{"domain_suffix": append([]string(nil), protectedProxySuffixes...), "action": "route", "server": "private-dns"})

	if !p.wantsDirectDNS(useDirectDNS) {
		return rules
	}

	rules = append(rules, obj{"rule_set": []string{geositeCNTag}, "action": "route", "server": "direct-dns"})

	seedSet := make(map[string]bool)
	addSeeds := func(list []string) {
		for _, d := range list {
			seedSet[d] = true
		}
	}
	addSeeds(domesticDirectSuffixes)
	for _, a := range p.Apps {
		if a.Via == "direct" {
			if seeds, ok := directAppDomainSeeds[strings.ToLower(a.Match)]; ok {
				addSeeds(seeds)
			}
		}
	}
	for _, s := range sites {
		if s.Via != "direct" {
			continue
		}
		m := strings.ToLower(s.Match)
		for base, cdns := range pairedDirectSiteCDNs {
			if m == base || strings.HasSuffix(m, "."+base) {
				addSeeds(cdns)
			}
		}
	}
	if len(seedSet) > 0 {
		collected := make([]string, 0, len(seedSet))
		for d := range seedSet {
			collected = append(collected, d)
		}
		sort.Strings(collected)
		rules = append(rules, obj{"domain_suffix": collected, "action": "route", "server": "direct-dns"})
	}
	return rules
}

var realityKeyRE = regexp.MustCompile("^[A-Za-z0-9_-]{43}$")
var realityShortIDRE = regexp.MustCompile("^[0-9a-fA-F]{1,16}$")

// validRealityParams accepts a 43-char unpadded base64url X25519 public key and a
// 1..16 hex REALITY short ID. A REALITY SNI must be a real public hostname.
func validRealityParams(sni, pub, sid string) bool {
	if !realityKeyRE.MatchString(pub) || !realityShortIDRE.MatchString(sid) {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(pub)
	if err != nil || len(raw) != 32 || bytes.Equal(raw, make([]byte, 32)) {
		return false
	}
	lower := strings.ToLower(sni)
	for _, fake := range []string{".internal", ".local", ".localhost", ".lan", ".home.arpa"} {
		if strings.HasSuffix(lower, fake) {
			return false
		}
	}
	return true
}

func validateTLSParams(sni, certSha256, pskHex, realityPub, realitySID string, minIdle, maxIdle, idleTimeoutSec, padMin, padMax int) error {
	if len(sni) == 0 || len(sni) > 253 || !domain.MatchString(strings.ToLower(sni)) {
		return invalid
	}
	if realityPub != "" {
		if !validRealityParams(sni, realityPub, realitySID) || (certSha256 != "" && !upperHex64.MatchString(certSha256)) {
			return invalid
		}
	} else if realitySID != "" || !upperHex64.MatchString(certSha256) {
		return invalid
	}
	if !hex64.MatchString(pskHex) {
		return invalid
	}
	psk, e := hex.DecodeString(pskHex)
	if e != nil || len(psk) != 32 || bytes.Equal(psk, make([]byte, 32)) {
		clear(psk)
		return invalid
	}
	clear(psk)
	if minIdle < 0 || minIdle > 16 || maxIdle < 1 || maxIdle > 32 || minIdle > maxIdle {
		return invalid
	}
	if idleTimeoutSec < 15 || idleTimeoutSec > 600 {
		return invalid
	}
	if padMin < 0 || padMin > 1024 || padMax < 0 || padMax > 1024 || padMin > padMax {
		return invalid
	}
	return nil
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
			if seen[s] || len(s) > 253 || (r.Via != "proxy" && r.Via != "secondary" && r.Via != "direct" && r.Via != "deny" && !(list == 0 && r.Via == "web")) {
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
	if p.DirectDNS != "" && !validDirectDNS(p.DirectDNS) {
		return invalid
	}
	if p.Mode != "tls" && p.Secondary != nil {
		return invalid
	}
	if p.Mode == "tls" {
		if p.Address != "" || p.PrivateKey != "" || p.PublicKey != "" || p.PresharedKey != "" ||
			len(p.Parameters) > 0 || p.User != "" || p.HostKey != "" || p.SSHKey != "" {
			return invalid
		}
		if err := validateTLSParams(
			p.TlsSni, p.TlsCertSha256, p.TlsPskHex, p.TlsRealityPublicKey, p.TlsRealityShortId,
			p.TlsMinIdle, p.TlsMaxIdle, p.TlsIdleTimeoutSec,
			p.TlsPaddingMin, p.TlsPaddingMax,
		); err != nil {
			return invalid
		}
		if p.Secondary != nil {
			s := p.Secondary
			if s.Port < 1 || s.Port > 65535 || !validAddress(s.Host) {
				return invalid
			}
			if err := validateTLSParams(
				s.TlsSni, s.TlsCertSha256, s.TlsPskHex, s.TlsRealityPublicKey, s.TlsRealityShortId,
				s.TlsMinIdle, s.TlsMaxIdle, s.TlsIdleTimeoutSec,
				s.TlsPaddingMin, s.TlsPaddingMax,
			); err != nil {
				return invalid
			}
			if s.Host == p.Host && s.Port == p.Port &&
				strings.EqualFold(s.TlsSni, p.TlsSni) &&
				s.TlsCertSha256 == p.TlsCertSha256 &&
				s.TlsRealityPublicKey == p.TlsRealityPublicKey &&
				strings.EqualFold(s.TlsPskHex, p.TlsPskHex) {
				return invalid
			}
		}
		return nil
	}
	if p.TlsSni != "" || p.TlsCertSha256 != "" || p.TlsPskHex != "" || p.TlsRealityPublicKey != "" || p.TlsRealityShortId != "" {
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
		via := p.effectiveVia(a.Via)
		if p.Mode == "tcp" && via == "proxy" {
			rules = append(rules, decision(obj{"process_path_regex": []string{pattern}, "network": "udp"}, "deny"))
		}
		rules = append(rules, decision(obj{"process_path_regex": []string{pattern}}, via))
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
			via := p.effectiveVia(s.Via)
			if p.Mode == "tcp" && via == "proxy" {
				rules = append(rules, decision(obj{"process_path_regex": web, k: []string{strings.ToLower(s.Match)}, "network": "udp"}, "deny"))
			}
			rules = append(rules, decision(obj{"process_path_regex": web, k: []string{strings.ToLower(s.Match)}}, via))
		}
		rules = append(rules, decision(obj{"process_path_regex": web}, "choices"))
	}
	// Never route an unsupported datagram out of an SSH-only tunnel.
	if p.Mode == "tcp" && p.Default == "proxy" {
		rules = append(rules, decision(obj{"network": "udp"}, "deny"))
	}
	return rules
}
