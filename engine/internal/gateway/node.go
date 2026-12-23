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
	"net/netip"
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
}

func (c Config) Check() error {
	if err := c.Options.Check(); err != nil {
		return err
	}
	if c.TrialSource.IsValid() && (!c.Host.IsPrivate() || !c.TrialSource.Is4() || !c.TrialSource.IsPrivate() || c.TrialSource == c.Host || c.TrialSource == c.Client) {
		return bad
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
	extra := ""
	if o.Mode == "awg" {
		extra = "S1 = 16\nS2 = 16\nS3 = 16\nS4 = 16\nH1 = 2101\nH2 = 2102\nH3 = 2103\nH4 = 2104\n"
	}
	cli := fmt.Sprintf("[Interface]\nAddress = %s/32\nDNS = %s\nPrivateKey = %s\nMTU = %d\n%s\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nEndpoint = %s:%d\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n",
		o.Client, o.DNS, enc(c.Bytes()), MTU, extra, enc(s.PublicKey().Bytes()), cfg.Shared, o.Host, o.Port)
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
		opts.WriteString("s1=16\ns2=16\ns3=16\ns4=16\nh1=2101\nh2=2102\nh3=2103\nh4=2104\n")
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
