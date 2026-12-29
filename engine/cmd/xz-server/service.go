package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/xar2003/xingzhou-connect/engine/internal/gateway"
	"io"
	"net/netip"
	"os"
	"path/filepath"
)

// Legacy 0.1.0-preview.3 unit template (LimitNOFILE=4096). Retained solely to
// recognize and upgrade verified existing deployments transactionally.
const unitV01 = `[Unit]
Description=Xingzhou Connect personal gateway
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
NotifyAccess=main
DynamicUser=yes
LoadCredential=profile:/etc/xingzhou-connect/service.json
ExecStart=/usr/local/lib/xingzhou-connect/xz-server serve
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
CapabilityBoundingSet=
AmbientCapabilities=
UMask=0077
LimitNOFILE=4096
LimitCORE=0

[Install]
WantedBy=multi-user.target
`

// Current unit template (0.2.0-preview.1, 0.3.0, 0.4.0, 0.4.1, 0.5.0, 0.5.1, 0.6.0, 0.7.0, 0.7.1, 0.7.2, 0.8.0, and 0.9.0, LimitNOFILE=16384).
const unit = `[Unit]
Description=Xingzhou Connect personal gateway
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
NotifyAccess=main
DynamicUser=yes
LoadCredential=profile:/etc/xingzhou-connect/service.json
ExecStart=/usr/local/lib/xingzhou-connect/xz-server serve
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
CapabilityBoundingSet=
AmbientCapabilities=
UMask=0077
LimitNOFILE=16384
LimitCORE=0

[Install]
WantedBy=multi-user.target
`

var knownUnits = map[string]string{
	digest([]byte(unitV01)): unitV01,
	digest([]byte(unit)):    unit,
}

func currentUnitHash() string                 { return digest([]byte(unit)) }
func isKnownUnitHash(hash string) bool        { _, ok := knownUnits[hash]; return ok }
func knownUnitBody(hash string) (string, bool) { body, ok := knownUnits[hash]; return body, ok }

type staged struct{ files []string }

func (t *staged) rollback() {
	for i := len(t.files) - 1; i >= 0; i-- {
		_ = os.Remove(t.files[i])
	}
}
func (t *staged) put(path string, body io.Reader, mode os.FileMode) error {
	f, e := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, mode)
	if e != nil {
		return e
	}
	t.files = append(t.files, path)
	_, e = io.Copy(f, body)
	if e == nil {
		e = f.Sync()
	}
	if closeErr := f.Close(); e == nil {
		e = closeErr
	}
	return e
}
func makeFolder(dir string, perm os.FileMode, t *staged) error {
	if e := os.Mkdir(dir, perm); e != nil {
		return fmt.Errorf("cannot create dedicated folder %s; use a fresh server or restore intentionally", filepath.Base(dir))
	}
	t.files = append(t.files, dir)
	return nil
}

// Prepare an isolated, one-peer LAN trial. This command never registers,
// enables or starts a service. The caller owns the short-lived directory.
func trial(o gateway.Options, source netip.Addr, root string) (err error) {
	c, client, err := gateway.Generate(o)
	if err != nil {
		return err
	}
	defer clear(client)
	c.TrialSource = source
	if !source.IsValid() || c.Check() != nil {
		return errors.New("trial requires separate private host and source addresses")
	}
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	defer clear(data)
	t := new(staged)
	defer func() {
		if err != nil {
			t.rollback()
		}
	}()
	if err = makeFolder(root, 0700, t); err != nil {
		return err
	}
	if err = t.put(filepath.Join(root, "service.json"), bytes.NewReader(data), 0600); err != nil {
		return err
	}
	if err = t.put(filepath.Join(root, "client.conf"), bytes.NewReader(client), 0600); err != nil {
		return err
	}
	fmt.Println("Private LAN trial files created. No service started.")
	return nil
}
