package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"strings"

	"github.com/xar2003/xingzhou-connect/engine/internal/gateway"
)

const (
	serviceName   = title + ".service"
	configDir     = "/etc/" + title
	imagesDir     = "/usr/local/lib/" + title
	registryPath  = configDir + "/managed.json"
	pendingClient = configDir + "/client.pending"
	wantsDir      = "/etc/systemd/system/multi-user.target.wants"
	bootLink      = wantsDir + "/" + serviceName
)

var (
	unsafeState = errors.New("OWNERSHIP: unexpected or modified deployment; review without changing it")
	stale       = errors.New("STALE: inspect this service again before changing it")
	recovery    = errors.New("RECOVERY_REQUIRED: verify the service and retained files before continuing")
	hexID       = regexp.MustCompile("^[0-9a-f]{32}$")
	hexHash     = regexp.MustCompile("^[0-9a-f]{64}$")
	releaseRE   = regexp.MustCompile("^[0-9][A-Za-z0-9.-]{0,47}$")
)

// A unit setting alone does not prove what privileges the live process holds.
func restrictedService(data []byte) bool {
	var nonroot, noCaps, noGain bool
	for _, row := range strings.Split(string(data), "\n") {
		f := strings.Fields(row)
		if len(f) == 0 {
			continue
		}
		switch f[0] {
		case "Uid:":
			nonroot = len(f) == 5 && f[1] != "0" && f[1] == f[2] && f[1] == f[3] && f[1] == f[4]
		case "CapEff:":
			noCaps = len(f) == 2 && len(f[1]) > 0 && strings.Trim(f[1], "0") == ""
		case "NoNewPrivs:":
			noGain = len(f) == 2 && f[1] == "1"
		}
	}
	return nonroot && noCaps && noGain
}

func digest(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }
func newID() string {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		panic("identity unavailable")
	}
	return hex.EncodeToString(id[:])
}

type image struct{ Version, SHA256 string }

func (i image) valid() bool      { return releaseRE.MatchString(i.Version) && hexHash.MatchString(i.SHA256) }
func (i image) filename() string { return "image-" + i.SHA256 }
func (i image) path() string     { return imagesDir + "/" + i.filename() }

// Current always denotes the last verified image, including during restart.
// A pending image is never treated as successful without a runtime check.
type registry struct {
	Schema                           int
	ID                               string
	Current                          image
	Previous, Pending                *image
	ConfigHash, UnitHash, ClientHash string
	PreviousUnitHash                 string `json:",omitempty"`
	PendingUnitHash                  string `json:",omitempty"`
}

func (m registry) stamp() string {
	raw, _ := json.Marshal(m)
	return digest(raw)[:32]
}
func parseRegistry(data []byte) (registry, error) {
	var m registry
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&m) != nil || d.Decode(new(any)) != io.EOF || m.Schema != 1 || !hexID.MatchString(m.ID) || !m.Current.valid() ||
		!hexHash.MatchString(m.ConfigHash) || !isKnownUnitHash(m.UnitHash) || m.ClientHash != "" && !hexHash.MatchString(m.ClientHash) {
		return registry{}, unsafeState
	}
	if m.Previous == nil && m.PreviousUnitHash != "" || m.Pending == nil && m.PendingUnitHash != "" {
		return registry{}, unsafeState
	}
	if m.Previous != nil {
		if !m.Previous.valid() || m.Previous.SHA256 == m.Current.SHA256 {
			return registry{}, unsafeState
		}
		if m.PreviousUnitHash != "" && !isKnownUnitHash(m.PreviousUnitHash) {
			return registry{}, unsafeState
		}
	}
	if m.Pending != nil {
		if !m.Pending.valid() || m.Pending.SHA256 == m.Current.SHA256 ||
			m.Previous != nil && m.Previous.SHA256 == m.Pending.SHA256 && *m.Previous != *m.Pending {
			return registry{}, unsafeState
		}
		if m.PendingUnitHash != "" && !isKnownUnitHash(m.PendingUnitHash) {
			return registry{}, unsafeState
		}
	}
	return m, nil
}
func (m registry) effectivePreviousUnitHash() string {
	if m.PreviousUnitHash != "" {
		return m.PreviousUnitHash
	}
	return m.UnitHash
}
func (m registry) effectivePendingUnitHash() string {
	if m.PendingUnitHash != "" {
		return m.PendingUnitHash
	}
	return m.UnitHash
}
func (m registry) acceptsUnitHash(hash string) bool {
	if !isKnownUnitHash(hash) {
		return false
	}
	if hash == m.UnitHash {
		return true
	}
	return m.Pending != nil && m.PendingUnitHash != "" && hash == m.PendingUnitHash
}
func (m registry) beginUpgrade(candidate image, targetUnitHash string) (registry, error) {
	if m.Pending != nil || !candidate.valid() || candidate.SHA256 == m.Current.SHA256 || !isKnownUnitHash(targetUnitHash) {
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
func (m registry) beginRollback() (registry, error) {
	if m.Pending != nil || m.Previous == nil {
		return m, unsafeState
	}
	return m.beginUpgrade(*m.Previous, m.effectivePreviousUnitHash())
}
func (m registry) abortPending() (registry, error) {
	if m.Pending == nil {
		return m, unsafeState
	}
	m.Pending = nil
	m.PendingUnitHash = ""
	return m, nil
}
func (m registry) commit() (registry, error) {
	if m.Pending == nil || !m.Pending.valid() || m.Pending.SHA256 == m.Current.SHA256 {
		return m, unsafeState
	}
	nextUnit := m.effectivePendingUnitHash()
	if !isKnownUnitHash(nextUnit) {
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
func (m registry) images() map[string]image {
	r := map[string]image{m.Current.filename(): m.Current}
	for _, i := range []*image{m.Previous, m.Pending} {
		if i != nil {
			r[i.filename()] = *i
		}
	}
	return r
}

type target struct {
	Opt    gateway.Options
	Source netip.Addr
}

func parseTarget(args []string) (target, error) {
	var src netip.Addr
	var options []string
	seen := map[string]bool{}
	for i := 0; i < len(args); i += 2 {
		key := args[i]
		if i+1 >= len(args) || seen[key] || !strings.HasPrefix(key, "--") || strings.Contains(key, "=") {
			return target{}, usage
		}
		seen[key] = true
		if key == "--lan-source" {
			a, e := netip.ParseAddr(args[i+1])
			if e != nil || !a.Is4() || !a.IsPrivate() {
				return target{}, usage
			}
			src = a
		} else {
			options = append(options, key, args[i+1])
		}
	}
	o, e := parse(options)
	if e != nil {
		return target{}, e
	}
	if src.IsValid() && (!o.Host.IsPrivate() || src == o.Host || src == o.Client) {
		return target{}, usage
	}
	if o.Host.IsPrivate() && !src.IsValid() {
		return target{}, errors.New("LAN_SOURCE_REQUIRED: specify one directly connected LAN client")
	}
	return target{o, src}, nil
}
func (t target) generate() (gateway.Config, []byte, error) {
	c, cli, e := gateway.Generate(t.Opt)
	if e != nil {
		return c, nil, e
	}
	c.TrialSource = t.Source
	if c.Check() != nil {
		clear(cli)
		return c, nil, usage
	}
	return c, cli, nil
}

func parseChange(a []string) (string, string, error) {
	if len(a) < 3 || a[1] != "--expect" || !hexID.MatchString(a[2]) {
		return "", "", usage
	}
	switch a[0] {
	case "ack":
		if len(a) == 5 && a[3] == "--receipt" && hexHash.MatchString(a[4]) {
			return a[2], a[4], nil
		}
	case "restart", "uninstall", "upgrade", "rollback", "claim":
		if len(a) == 3 {
			return a[2], "", nil
		}
	}
	return "", "", usage
}

// Only public endpoint and deployment status are printed by management calls.
// The separate claim operation sends a client profile over a private pipe.
type report struct {
	State, ID, Stamp, Mode, Host, Source, Version, SHA256, Previous, PreviousHash string
	Port                                                                          uint16
	Active, Enabled, CanClaim, Recoverable                                        bool
	PID                                                                           int
}

func printReport(r report) error { return json.NewEncoder(os.Stdout).Encode(r) }
