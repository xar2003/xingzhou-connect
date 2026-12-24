package gateway

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/xar2003/xingzhou-connect/engine/internal/udpbind"
	"math/big"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

type Options struct {
	Mode   string
	Host   netip.Addr
	Port   uint16
	Client netip.Addr
	DNS    netip.Addr
}
type Config struct {
	Options
	ServerSecret string
	ClientPublic string
	Shared       string
	TrialSource  netip.Addr
	Parameters   map[string]string `json:"Parameters,omitempty"`
}

var (
	awgParamName = regexp.MustCompile("^(jc|jmin|jmax|s[1-4]|h[1-4])$")
	awgNumRange  = regexp.MustCompile("^[0-9]{1,10}(-[0-9]{1,10})?$")
)

var awgClientOrder = []struct{ key, label string }{
	{"jc", "Jc"},
	{"jmin", "Jmin"},
	{"jmax", "Jmax"},
	{"s1", "S1"},
	{"s2", "S2"},
	{"s3", "S3"},
	{"s4", "S4"},
	{"h1", "H1"},
	{"h2", "H2"},
	{"h3", "H3"},
	{"h4", "H4"},
}

type headerRange struct{ lo, hi uint32 }

func validateAWGParams(params map[string]string) error {
	var (
		jmin, jmax       uint64
		hasJmin, hasJmax bool
		headers          []headerRange
	)
	for name, v := range params {
		if !awgParamName.MatchString(name) || !awgNumRange.MatchString(v) {
			return bad
		}
		parts := strings.Split(v, "-")
		if len(parts) > 1 && name[0] != 'h' {
			return bad
		}
		var prev uint64
		for i, part := range parts {
			n, e := strconv.ParseUint(part, 10, 32)
			if e != nil || (i > 0 && n < prev) || (name[0] != 'h' && n > 1400) || (name == "jc" && n > 128) {
				return bad
			}
			prev = n
		}
		switch name {
		case "jmin":
			jmin, hasJmin = prev, true
		case "jmax":
			jmax, hasJmax = prev, true
		case "h1", "h2", "h3", "h4":
			lo, _ := strconv.ParseUint(parts[0], 10, 32)
			hi := lo
			if len(parts) == 2 {
				hi, _ = strconv.ParseUint(parts[1], 10, 32)
			}
			headers = append(headers, headerRange{lo: uint32(lo), hi: uint32(hi)})
		}
	}
	if hasJmin && hasJmax && jmin > jmax {
		return bad
	}
	for i := 0; i < len(headers); i++ {
		for j := i + 1; j < len(headers); j++ {
			if headers[i].lo <= headers[j].hi && headers[j].lo <= headers[i].hi {
				return bad
			}
		}
	}
	return nil
}

func randBetween(lo, hi uint64) (uint64, error) {
	span := hi - lo + 1
	n, err := rand.Int(rand.Reader, new(big.Int).SetUint64(span))
	if err != nil {
		return 0, err
	}
	return lo + n.Uint64(), nil
}

func generateAWGParams() (map[string]string, error) {
	jc, err := randBetween(3, 8)
	if err != nil {
		return nil, err
	}
	jmin, err := randBetween(40, 120)
	if err != nil {
		return nil, err
	}
	jmax, err := randBetween(jmin+60, 400)
	if err != nil {
		return nil, err
	}
	s1, err := randBetween(15, 120)
	if err != nil {
		return nil, err
	}
	var s2 uint64
	for {
		s2, err = randBetween(15, 120)
		if err != nil {
			return nil, err
		}
		if s2+92 != s1+148 {
			break
		}
	}
	var s3 uint64
	for {
		s3, err = randBetween(15, 120)
		if err != nil {
			return nil, err
		}
		if s3+64 != s1+148 && s3+64 != s2+92 {
			break
		}
	}
	s4, err := randBetween(8, 32)
	if err != nil {
		return nil, err
	}
	seenH := make(map[uint64]bool, 4)
	var h [4]uint64
	for i := range h {
		for {
			v, e := randBetween(100000, 2000000000)
			if e != nil {
				return nil, e
			}
			if !seenH[v] {
				seenH[v] = true
				h[i] = v
				break
			}
		}
	}
	return map[string]string{
		"jc":   strconv.FormatUint(jc, 10),
		"jmin": strconv.FormatUint(jmin, 10),
		"jmax": strconv.FormatUint(jmax, 10),
		"s1":   strconv.FormatUint(s1, 10),
		"s2":   strconv.FormatUint(s2, 10),
		"s3":   strconv.FormatUint(s3, 10),
		"s4":   strconv.FormatUint(s4, 10),
		"h1":   strconv.FormatUint(h[0], 10),
		"h2":   strconv.FormatUint(h[1], 10),
		"h3":   strconv.FormatUint(h[2], 10),
		"h4":   strconv.FormatUint(h[3], 10),
	}, nil
}

func (c Config) Check() error {
	if err := c.Options.Check(); err != nil {
		return err
	}
	if c.TrialSource.IsValid() && (!c.Host.IsPrivate() || !c.TrialSource.Is4() || !c.TrialSource.IsPrivate() || c.TrialSource == c.Host || c.TrialSource == c.Client) {
		return bad
	}
	if c.Mode == "wg" && len(c.Parameters) > 0 {
		return bad
	}
	if c.Mode == "awg" && len(c.Parameters) > 0 {
		if err := validateAWGParams(c.Parameters); err != nil {
			return err
		}
	}
	return nil
}

// The trial mode binds only the chosen local LAN address and accepts packets
// from one nominated test machine. Protocol authentication is still required.
func (c Config) Listener() conn.Bind {
	if !c.TrialSource.IsValid() {
		return conn.NewDefaultBind()
	}
	return &udpbind.Bind{Local: netip.AddrPortFrom(c.Host, c.Port), Peer: netip.AddrPortFrom(c.TrialSource, 0)}
}

var bad = errors.New("invalid node parameters")

func (o Options) Check() error {
	if o.Mode != "wg" && o.Mode != "awg" || !o.Host.Is4() || !o.Host.IsGlobalUnicast() || o.Host.As4()[0] == 0 ||
		o.Host.As4()[0] >= 224 || o.Port < 1024 || !o.Client.Is4() || !o.Client.IsPrivate() || !Public(o.DNS) ||
		o.DNS == o.Host || o.Host == o.Client {
		return bad
	}
	return nil
}

// Standard library X25519 keys are never supplied on a command line. A fresh
// client private key is exported once and is absent from the service state.
func Generate(o Options) (Config, []byte, error) {
	if err := o.Check(); err != nil {
		return Config{}, nil, err
	}
	s, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return Config{}, nil, err
	}
	c, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return Config{}, nil, err
	}
	shared := make([]byte, 32)
	defer clear(shared)
	if _, err = rand.Read(shared); err != nil {
		return Config{}, nil, err
	}
	enc := base64.StdEncoding.EncodeToString
	cfg := Config{Options: o, ServerSecret: enc(s.Bytes()), ClientPublic: enc(c.PublicKey().Bytes()), Shared: enc(shared)}
	var extra strings.Builder
	if o.Mode == "awg" {
		params, err := generateAWGParams()
		if err != nil {
			return Config{}, nil, err
		}
		cfg.Parameters = params
		for _, item := range awgClientOrder {
			if v, ok := params[item.key]; ok {
				fmt.Fprintf(&extra, "%s = %s\n", item.label, v)
			}
		}
	}
	cli := fmt.Sprintf("[Interface]\nAddress = %s/32\nDNS = %s\nPrivateKey = %s\nMTU = %d\n%s\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nEndpoint = %s:%d\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n",
		o.Client, o.DNS, enc(c.Bytes()), MTU, extra.String(), enc(s.PublicKey().Bytes()), cfg.Shared, o.Host, o.Port)
	return cfg, []byte(cli), nil
}

func (c Config) Start(bind conn.Bind, handler Forward) (*device.Device, error) {
	if err := c.Check(); err != nil {
		return nil, err
	}
	var keys [3][]byte
	for i, k := range []string{c.ServerSecret, c.ClientPublic, c.Shared} {
		raw, e := base64.StdEncoding.Strict().DecodeString(k)
		if e != nil || len(raw) != 32 {
			return nil, bad
		}
		keys[i] = raw
		defer clear(raw)
	}
	var opts strings.Builder
	fmt.Fprintf(&opts, "private_key=%x\nlisten_port=%d\n", keys[0], c.Port)
	if c.Mode == "awg" {
		if len(c.Parameters) > 0 {
			names := make([]string, 0, len(c.Parameters))
			for k := range c.Parameters {
				names = append(names, k)
			}
			sort.Strings(names)
			for _, k := range names {
				fmt.Fprintf(&opts, "%s=%s\n", k, c.Parameters[k])
			}
		} else {
			opts.WriteString("s1=16\ns2=16\ns3=16\ns4=16\nh1=2101\nh2=2102\nh3=2103\nh4=2104\n")
		}
	}
	fmt.Fprintf(&opts, "replace_peers=true\npublic_key=%x\npreshared_key=%x\nallowed_ip=%s/32\n", keys[1], keys[2], c.Client)
	stack, e := New(c.Client, handler)
	if e != nil {
		return nil, e
	}
	dev := device.NewDevice(stack, bind, device.NewLogger(device.LogLevelSilent, ""))
	if dev.IpcSet(opts.String()) != nil || dev.Up() != nil {
		dev.Close()
		return nil, errors.New("node startup failed; check UDP port availability")
	}
	return dev, nil
}
