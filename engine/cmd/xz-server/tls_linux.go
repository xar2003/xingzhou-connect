//go:build linux

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/xar2003/xingzhou-connect/engine/internal/tdtls"
)

var tlsStartupFailed = errors.New("START_FAILED: could not verify the active AnyTLS image, privileges, TCP socket and enabled state")

func tlsImagePath(i image) string { return tlsImagesDir + "/" + i.filename() }

func detectBbrEnabled() bool {
	raw, err := os.ReadFile("/proc/sys/net/ipv4/tcp_congestion_control")
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(raw)) == "bbr"
}

func resolveWanDev(requested string) string {
	if requested != "" && requested != "auto" {
		return requested
	}
	raw, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return "enp1s0"
	}
	return parseDefaultRouteDev(raw)
}

func confirmTLSImage(i image) error {
	if !i.valid() {
		return unsafeState
	}
	f, err := os.OpenFile(tlsImagePath(i), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return unsafeState
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !regular(st, 0755, 64<<20) {
		return unsafeState
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, 64<<20+1))
	if e != nil || n != st.Size() || hex.EncodeToString(h.Sum(nil)) != i.SHA256 {
		return unsafeState
	}
	return nil
}

func getTLSUnit() (map[string]string, error) {
	const fields = "LoadState,ActiveState,SubState,MainPID,FragmentPath,DropInPaths,NeedDaemonReload,UnitFileState,Names"
	raw, e := ctl("show", "--property="+fields, tlsServiceName)
	if e != nil {
		return nil, errors.New("SYSTEMD_QUERY")
	}
	m := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			m[k] = v
		}
	}
	if m["LoadState"] == "" || m["ActiveState"] == "" {
		return nil, errors.New("SYSTEMD_QUERY")
	}
	return m, nil
}

func tlsUnitOwned(u map[string]string) bool {
	return u["LoadState"] == "loaded" && u["FragmentPath"] == tlsUnitPath && u["DropInPaths"] == "" && u["NeedDaemonReload"] == "no" && u["Names"] == tlsServiceName
}

func tlsUnitOwnedPending(u map[string]string) bool {
	return u["LoadState"] == "loaded" && u["FragmentPath"] == tlsUnitPath && u["DropInPaths"] == "" && u["Names"] == tlsServiceName
}

func tlsBootOwned() bool {
	link, e := os.Readlink(tlsBootLink)
	return e == nil && link == tlsUnitPath
}

func tcpPortBusy(port uint16) bool {
	for _, p := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		raw, e := os.ReadFile(p)
		if e != nil {
			if p == "/proc/net/tcp6" && errors.Is(e, fs.ErrNotExist) {
				continue
			}
			return true
		}
		for _, l := range strings.Split(string(raw), "\n") {
			f := strings.Fields(l)
			// State 0A = TCP_LISTEN
			if len(f) > 3 && f[3] == "0A" && strings.HasSuffix(f[1], fmt.Sprintf(":%04X", port)) {
				return true
			}
		}
	}
	return false
}

func ownsTCP(pid int, port uint16) bool {
	dir := "/proc/" + strconv.Itoa(pid) + "/fd"
	fds, e := os.ReadDir(dir)
	if e != nil {
		return false
	}
	sockets := map[string]bool{}
	for _, fd := range fds {
		link, err := os.Readlink(filepath.Join(dir, fd.Name()))
		if err == nil && strings.HasPrefix(link, "socket:[") {
			sockets[link] = true
		}
	}
	portHex := fmt.Sprintf(":%04X", port)
	for _, procFile := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, e := os.ReadFile(procFile)
		if e != nil {
			continue
		}
		for _, l := range strings.Split(string(data), "\n") {
			f := strings.Fields(l)
			if len(f) >= 10 && f[3] == "0A" && strings.HasSuffix(f[1], portHex) && sockets["socket:["+f[9]+"]"] {
				return true
			}
		}
	}
	return false
}

func freeTLSLayout() error {
	for _, path := range []string{
		tlsConfigDir,
		tlsImagesDir,
		tlsUnitPath,
		tlsBootLink,
		tlsUnitPath + ".d",
		"/run/systemd/system/" + tlsServiceName + ".d",
		"/usr/lib/systemd/system/" + tlsServiceName + ".d",
	} {
		if !absent(path) {
			return errors.New("CONFLICT: existing xingzhou-tls deployment, unit or override")
		}
	}
	u, e := getTLSUnit()
	if e != nil {
		return e
	}
	if u["LoadState"] != "not-found" || u["ActiveState"] != "inactive" {
		return errors.New("CONFLICT: existing xingzhou-tls systemd unit")
	}
	return nil
}

func readTLSDeployment() (tlsRegistry, string, error) {
	fail := func() (tlsRegistry, string, error) { return tlsRegistry{}, "", unsafeState }
	if !ownedDir(tlsConfigDir, 0700) || !ownedDir(tlsImagesDir, 0755) ||
		!absent(tlsUnitPath+".d") ||
		!absent("/run/systemd/system/"+tlsServiceName+".d") ||
		!absent("/usr/lib/systemd/system/"+tlsServiceName+".d") ||
		(!absent(tlsBootLink) && !tlsBootOwned()) {
		return fail()
	}
	raw, e := trustedFile(tlsRegistryPath, 0600, 8192, "")
	if e != nil {
		return fail()
	}
	m, e := parseTLSRegistry(raw)
	if e != nil {
		return fail()
	}
	cfgFiles := map[string]bool{
		"managed.json": true,
		"cert.pem":     true,
		"key.pem":      true,
		"psk.hex":      true,
	}
	if m.ClientHash != "" {
		cfgFiles["tls-nodes.json"] = true
		v, err := trustedFile(tlsClientPath, 0600, 16384, m.ClientHash)
		if err != nil {
			return fail()
		}
		clear(v)
	} else if !absent(tlsClientPath) {
		// Backward compatibility with legacy 0.3.0/0.4.0/0.4.1 CLI installs
		// where ClientHash is empty yet tls-nodes.json (0600) still exists.
		v, err := trustedFile(tlsClientPath, 0600, 16384, "")
		if err != nil {
			return fail()
		}
		clear(v)
		cfgFiles["tls-nodes.json"] = true
	}
	if m.MembersHash != "" {
		cfgFiles["members.json"] = true
		memRaw, err := trustedFile(tlsMembersPath, 0600, maxMembersFileSize, m.MembersHash)
		if err != nil {
			return fail()
		}
		if _, err := parseMembersFile(memRaw); err != nil {
			clear(memRaw)
			return fail()
		}
		clear(memRaw)
	}
	if m.RealityHash != "" {
		cfgFiles["reality.json"] = true
		realRaw, err := trustedFile(tlsRealityPath, 0600, 8192, m.RealityHash)
		if err != nil {
			return fail()
		}
		rc, priv, perr := tdtls.ParseRealityConfigFile(realRaw)
		clear(realRaw)
		clear(priv)
		if perr != nil || rc.PublicKey != m.RealityPublicKey || rc.ShortID != strings.ToLower(m.RealityShortID) {
			return fail()
		}
	}
	if !exact(tlsConfigDir, cfgFiles) {
		return fail()
	}
	certPEM, err := trustedFile(tlsCertPath, 0644, 16384, m.CertHash)
	if err != nil {
		return fail()
	}
	certSHA256, err := certFingerprintFromPEM(certPEM)
	if err != nil {
		return fail()
	}
	keyPEM, err := trustedFile(tlsKeyPath, 0600, 16384, m.KeyHash)
	if err != nil {
		return fail()
	}
	clear(keyPEM)
	pskRaw, err := trustedFile(tlsPSKPath, 0600, 256, m.PSKHash)
	if err != nil {
		return fail()
	}
	clear(pskRaw)
	unitBody, err := trustedFile(tlsUnitPath, 0644, 16384, "")
	if err != nil || !m.acceptsUnitHash(digest(unitBody)) {
		return fail()
	}
	bins := map[string]bool{"xz-server": true}
	for name, i := range m.images() {
		if confirmTLSImage(i) != nil {
			return fail()
		}
		bins[name] = true
	}
	if !exact(tlsImagesDir, bins) {
		return fail()
	}
	name, e := os.Readlink(tlsServiceBin)
	if e != nil || (name != m.Current.filename() && (m.Pending == nil || name != m.Pending.filename())) {
		return fail()
	}
	u, err := getTLSUnit()
	if err != nil || (m.Pending == nil && !tlsUnitOwned(u)) || (m.Pending != nil && !tlsUnitOwnedPending(u)) {
		return fail()
	}
	if m.RealityHash != "" {
		// REALITY nodes never pin the legacy self-signed certificate.
		return m, "", nil
	}
	return m, certSHA256, nil
}

func tlsRunning(u map[string]string, i image, port uint16) (int, bool) {
	pid, e := strconv.Atoi(u["MainPID"])
	if e != nil || pid < 2 || !tlsUnitOwned(u) || u["ActiveState"] != "active" || u["SubState"] != "running" {
		return 0, false
	}
	status, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil || !restrictedTLSService(status, port) {
		return 0, false
	}
	exe, e := os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe")
	if e != nil || exe != tlsImagePath(i) || !ownsTCP(pid, port) {
		return 0, false
	}
	return pid, true
}

func tlsHealthy(i image, port uint16) (int, bool) {
	u, e := getTLSUnit()
	if e != nil || !tlsBootOwned() || u["UnitFileState"] != "enabled" {
		return 0, false
	}
	return tlsRunning(u, i, port)
}

func restartTLSAndCheck(i image, port uint16) error {
	if !tlsBootOwned() || confirmTLSImage(i) != nil {
		return unsafeState
	}
	link, e := os.Readlink(tlsServiceBin)
	u, err := getTLSUnit()
	if e != nil || link != i.filename() || err != nil || !tlsUnitOwned(u) {
		return unsafeState
	}
	if _, err = ctl("restart", tlsServiceName); err != nil {
		return tlsStartupFailed
	}
	pid, ok := tlsHealthy(i, port)
	if !ok {
		return tlsStartupFailed
	}
	time.Sleep(1100 * time.Millisecond)
	if p, ok := tlsHealthy(i, port); !ok || p != pid {
		return tlsStartupFailed
	}
	return nil
}

func showTLSReport() error {
	m, certSHA256, err := readTLSDeployment()
	if err != nil {
		return err
	}
	u, e := getTLSUnit()
	if e != nil || (m.Pending == nil && !tlsUnitOwned(u)) || (m.Pending != nil && !tlsUnitOwnedPending(u)) {
		return unsafeState
	}
	pid, ok := tlsRunning(u, m.Current, m.Port)
	supportsMembers := m.supportsMembersUnit(m.UnitHash) && m.MembersHash != ""
	r := tlsReport{
		State:           "stopped",
		ID:              m.ID,
		Stamp:           m.stamp(),
		Mode:            "tls",
		Host:            m.Host,
		Port:            m.Port,
		SNI:             m.SNI,
		CertSHA256:      certSHA256,
		WanDev:          m.WanDev,
		Version:         m.Current.Version,
		SHA256:          m.Current.SHA256,
		PID:             pid,
		Active:          ok,
		Enabled:         tlsBootOwned() && u["UnitFileState"] == "enabled",
		CanClaim:        m.ClientHash != "",
		Recoverable:     m.Pending != nil,
		BbrEnabled:            detectBbrEnabled(),
		SupportsMembers:       supportsMembers,
		SupportsSubscriptions: m.MembersHash != "",
		RealityPublicKey:      m.RealityPublicKey,
		RealityShortID:        m.RealityShortID,
		SupportsReality:       versionAtLeast(m.Current.Version, "0.9.7"),
	}
	if supportsMembers {
		r.MaxMembers = tlsMaxMembers
		if store, raw, err := readMembersFile(m.MembersHash); err == nil {
			clear(raw)
			r.ActiveMembers = store.activeCount()
		}
	}
	if m.Previous != nil {
		r.Previous = m.Previous.Version
		r.PreviousHash = m.Previous.SHA256
	}
	if ok && r.Enabled {
		r.State = "ready"
	}
	if m.Pending != nil {
		r.State = "recovery"
	}
	return printTLSReport(r)
}

func saveTLSRegistry(m tlsRegistry) error {
	data, err := encode(m)
	if err != nil {
		return err
	}
	if _, err = parseTLSRegistry(data); err != nil {
		return err
	}
	tmp := filepath.Join(tlsConfigDir, ".next-"+newID())
	t := new(staged)
	defer t.rollback()
	if err = t.put(tmp, bytes.NewReader(data), 0600); err != nil {
		return err
	}
	if err = os.Rename(tmp, tlsRegistryPath); err != nil {
		return err
	}
	return syncDir(tlsConfigDir)
}

func selectTLSImage(i image) error {
	if err := confirmTLSImage(i); err != nil {
		return err
	}
	temp := filepath.Join(tlsImagesDir, ".next-"+newID())
	if err := os.Symlink(i.filename(), temp); err != nil {
		return err
	}
	if err := os.Rename(temp, tlsServiceBin); err != nil {
		_ = os.Remove(temp)
		return err
	}
	return syncDir(tlsImagesDir)
}

func writeTLSUnitFile(m tlsRegistry, unitHash string) error {
	body, ok := m.unitBodyForHash(unitHash)
	if !ok {
		return unsafeState
	}
	dir := filepath.Dir(tlsUnitPath)
	tmp := filepath.Join(dir, ".next-"+tlsServiceName+"-"+newID())
	t := new(staged)
	defer t.rollback()
	if err := t.put(tmp, bytes.NewReader([]byte(body)), 0644); err != nil {
		return err
	}
	if err := os.Rename(tmp, tlsUnitPath); err != nil {
		return err
	}
	if err := syncDir(dir); err != nil {
		return err
	}
	if _, err := trustedFile(tlsUnitPath, 0644, 16384, unitHash); err != nil {
		return err
	}
	if _, err := ctl("daemon-reload"); err != nil {
		return err
	}
	return nil
}

func finishTLSClaim(m tlsRegistry) error {
	// Only the delivery copy is removed. The server TLS cert, key and PSK do not change.
	old := m
	m.ClientHash = ""
	if e := saveTLSRegistry(m); e != nil {
		return recovery
	}
	if e := os.Remove(tlsClientPath); e != nil {
		_ = saveTLSRegistry(old)
		return recovery
	}
	if syncDir(tlsConfigDir) != nil {
		return recovery
	}
	return nil
}

func stopTLSOwned() error {
	u, e := getTLSUnit()
	if e != nil || !tlsUnitOwnedPending(u) {
		return unsafeState
	}
	if _, e = ctl("stop", tlsServiceName); e != nil {
		return recovery
	}
	u, e = getTLSUnit()
	if e != nil || u["MainPID"] != "0" || !tlsUnitOwnedPending(u) || u["ActiveState"] != "inactive" && u["ActiveState"] != "failed" {
		return recovery
	}
	if u["ActiveState"] == "failed" {
		if _, e = ctl("reset-failed", tlsServiceName); e != nil {
			return recovery
		}
	}
	return nil
}

func removeTLSImage(i image) error {
	if e := confirmTLSImage(i); e != nil {
		return e
	}
	if err := os.Remove(tlsImagePath(i)); err != nil {
		return err
	}
	return syncDir(tlsImagesDir)
}

func resumeTLSCurrent(m tlsRegistry) error {
	if m.Pending == nil {
		return unsafeState
	}
	if stopTLSOwned() != nil {
		return recovery
	}
	unitBody, err := trustedFile(tlsUnitPath, 0644, 16384, "")
	if err != nil {
		return recovery
	}
	if digest(unitBody) != m.UnitHash {
		if writeTLSUnitFile(m, m.UnitHash) != nil {
			return recovery
		}
	} else if u, e := getTLSUnit(); e != nil || u["NeedDaemonReload"] != "no" {
		if _, e := ctl("daemon-reload"); e != nil {
			return recovery
		}
	}
	if selectTLSImage(m.Current) != nil || restartTLSAndCheck(m.Current, m.Port) != nil {
		return recovery
	}
	candidate := *m.Pending
	aborted, err := m.abortPending()
	if err != nil {
		return recovery
	}
	if aborted.isV1UnitHash(aborted.UnitHash) && aborted.MembersHash != "" {
		store, raw, rerr := readMembersFile(aborted.MembersHash)
		if rerr != nil {
			return recovery
		}
		clear(raw)
		if len(store.Members) != 0 {
			return recovery
		}
		aborted.MembersHash = ""
		if saveTLSRegistry(aborted) != nil {
			return recovery
		}
		if os.Remove(tlsMembersPath) != nil || syncDir(tlsConfigDir) != nil {
			return recovery
		}
	} else if saveTLSRegistry(aborted) != nil {
		return recovery
	}
	if (aborted.Previous == nil || candidate != *aborted.Previous) && removeTLSImage(candidate) != nil {
		return recovery
	}
	if _, _, err := readTLSDeployment(); err != nil {
		return recovery
	}
	return nil
}

func replaceTLSImage(m tlsRegistry, rollback bool) error {
	if !tlsBootOwned() {
		return unsafeState
	}
	if m.Pending != nil {
		if !rollback {
			return recovery
		}
		return resumeTLSCurrent(m)
	}
	if !rollback {
		if _, ok := tlsHealthy(m.Current, m.Port); !ok {
			return errors.New("UNHEALTHY: upgrade requires a working baseline")
		}
	}
	var pending tlsRegistry
	var err error
	var stagedTx *staged
	if rollback {
		if m.Previous == nil {
			return errors.New("NO_ROLLBACK: no previous image")
		}
		pending, err = m.beginRollback()
		if err != nil {
			return err
		}
		if m.isReality() && (pending.Pending == nil || !versionAtLeast(pending.Pending.Version, "0.9.7")) {
			return errors.New("ROLLBACK_BLOCKED_REALITY: the previous image cannot serve REALITY; upgrade instead of rolling back")
		}
		targetUnit := pending.effectivePendingUnitHash()
		if pending.isV1UnitHash(targetUnit) && pending.MembersHash != "" {
			store, raw, rerr := readMembersFile(pending.MembersHash)
			if rerr != nil {
				return rerr
			}
			clear(raw)
			if len(store.Members) > 0 {
				return errors.New("MEMBERS_PRESENT: revoke and prune members before rolling back to pre-0.7.0")
			}
		}
		if pending.Pending != nil && isPre080Version(pending.Pending.Version) && pending.MembersHash != "" {
			store, raw, rerr := readMembersFile(pending.MembersHash)
			if rerr != nil {
				return rerr
			}
			clear(raw)
			for i := range store.Members {
				if store.Members[i].SubTokenHex != "" {
					return errors.New("SUB_TOKENS_PRESENT: rotate/revoke subscription members before rolling back to pre-0.8.0")
				}
			}
		}
	} else {
		info, src, e := installerImage()
		if e != nil {
			return e
		}
		defer src.Close()
		targetUnit := m.expectedUnitHash()
		if info == m.Current && m.UnitHash == targetUnit {
			return nil
		}
		if m.Previous != nil && info.SHA256 == m.Previous.SHA256 {
			return errors.New("USE_ROLLBACK: this build is the previous image")
		}
		tx := new(staged)
		if tx.put(tlsImagePath(info), src, 0755) != nil || confirmTLSImage(info) != nil || syncDir(tlsImagesDir) != nil {
			tx.rollback()
			return errors.New("STAGING: candidate failed integrity verification")
		}
		pending, err = m.beginUpgrade(info, targetUnit)
		if err != nil {
			tx.rollback()
			return err
		}
		if pending.MembersHash == "" {
			if !absent(tlsMembersPath) {
				tx.rollback()
				return unsafeState
			}
			emptyMembers, e := encodeEmptyMembersFile()
			if e != nil {
				tx.rollback()
				return e
			}
			if tx.put(tlsMembersPath, bytes.NewReader(emptyMembers), 0600) != nil || syncDir(tlsConfigDir) != nil {
				tx.rollback()
				return errors.New("STAGING: could not initialize members.json")
			}
			pending.MembersHash = digest(emptyMembers)
		}
		stagedTx = tx
	}
	if saveTLSRegistry(pending) != nil {
		if stagedTx != nil {
			stagedTx.rollback()
		}
		return recovery
	}
	if pending.PendingUnitHash != "" {
		if writeTLSUnitFile(pending, pending.PendingUnitHash) != nil {
			if resumeTLSCurrent(pending) != nil {
				return recovery
			}
			return errors.New("UPDATE_ROLLED_BACK: unit update failed; previous image verified and restored")
		}
	}
	candidate := *pending.Pending
	if selectTLSImage(candidate) != nil || restartTLSAndCheck(candidate, pending.Port) != nil {
		if resumeTLSCurrent(pending) != nil {
			return recovery
		}
		return errors.New("UPDATE_ROLLED_BACK: startup failed; previous image verified and restored")
	}
	next, e := pending.commit()
	if e != nil {
		return recovery
	}
	if next.isV1UnitHash(next.UnitHash) && next.MembersHash != "" {
		next.MembersHash = ""
		if saveTLSRegistry(next) != nil {
			return recovery
		}
		if os.Remove(tlsMembersPath) != nil || syncDir(tlsConfigDir) != nil {
			return recovery
		}
	} else if saveTLSRegistry(next) != nil {
		return recovery
	}
	if m.Previous != nil && *m.Previous != next.Current && removeTLSImage(*m.Previous) != nil {
		return recovery
	}
	if _, _, e = readTLSDeployment(); e != nil {
		return recovery
	}
	return nil
}

func uninstallTLS(expected tlsRegistry) error {
	m, _, e := readTLSDeployment()
	if e != nil || m.stamp() != expected.stamp() {
		return unsafeState
	}
	if e = stopTLSOwned(); e != nil {
		return e
	}
	if !absent(tlsBootLink) {
		if !tlsBootOwned() || os.Remove(tlsBootLink) != nil || syncDir(wantsDir) != nil {
			return recovery
		}
	}
	if os.Remove(tlsUnitPath) != nil || syncDir(filepath.Dir(tlsUnitPath)) != nil {
		return recovery
	}
	if _, e = ctl("daemon-reload"); e != nil {
		return recovery
	}
	u, err := getTLSUnit()
	if err != nil || u["LoadState"] != "not-found" || u["ActiveState"] != "inactive" {
		return recovery
	}
	if os.Remove(tlsServiceBin) != nil {
		return recovery
	}
	for _, i := range m.images() {
		if removeTLSImage(i) != nil {
			return recovery
		}
	}
	if os.Remove(tlsImagesDir) != nil {
		return recovery
	}
	if m.ClientHash != "" || !absent(tlsClientPath) {
		if os.Remove(tlsClientPath) != nil {
			return recovery
		}
	}
	if m.MembersHash != "" || !absent(tlsMembersPath) {
		if os.Remove(tlsMembersPath) != nil {
			return recovery
		}
	}
	if m.RealityHash != "" || !absent(tlsRealityPath) {
		if os.Remove(tlsRealityPath) != nil {
			return recovery
		}
	}
	for _, p := range []string{tlsCertPath, tlsKeyPath, tlsPSKPath, tlsRegistryPath, tlsConfigDir} {
		if os.Remove(p) != nil {
			return recovery
		}
	}
	_ = removeTLSNetworkTuning()
	if syncDir(filepath.Dir(tlsImagesDir)) != nil || syncDir(filepath.Dir(tlsConfigDir)) != nil {
		return recovery
	}
	if freeTLSLayout() != nil {
		return recovery
	}
	return nil
}

func removeTLSDeployment(m tlsRegistry) error {
	_, _ = ctl("stop", tlsServiceName)
	_, _ = ctl("reset-failed", tlsServiceName)
	if !absent(tlsBootLink) && tlsBootOwned() {
		_ = os.Remove(tlsBootLink)
		_ = syncDir(wantsDir)
	}
	_ = os.Remove(tlsUnitPath)
	_ = syncDir(filepath.Dir(tlsUnitPath))
	_, _ = ctl("daemon-reload")
	_ = os.Remove(tlsServiceBin)
	for _, i := range m.images() {
		_ = os.Remove(tlsImagePath(i))
	}
	_ = os.Remove(tlsImagesDir)
	for _, p := range []string{tlsCertPath, tlsKeyPath, tlsPSKPath, tlsClientPath, tlsMembersPath, tlsRealityPath, tlsRegistryPath, tlsConfigDir} {
		_ = os.Remove(p)
	}
	_ = removeTLSNetworkTuning()
	_ = syncDir(filepath.Dir(tlsImagesDir))
	_ = syncDir(filepath.Dir(tlsConfigDir))
	return freeTLSLayout()
}

func installTLS(opts tlsInstallOpts) (err error) {
	if err = freeTLSLayout(); err != nil {
		return err
	}
	if tcpPortBusy(opts.Port) {
		return errors.New("PORT_BUSY: chosen TCP port is already in use")
	}
	wanDev := resolveWanDev(opts.WanDev)
	gen, err := tdtls.GenerateConfig(tdtls.GenConfigParams{
		SNI:    opts.SNI,
		Server: opts.Host.String(),
		Port:   int(opts.Port),
		NodeID: opts.NodeID,
		Label:  opts.Label,
	})
	if err != nil {
		return err
	}
	defer clear(gen.KeyPEM)
	defer clear(gen.ClientJSON)
	clientJSON := gen.ClientJSON
	var realityGen tdtls.GenRealityConfigResult
	if opts.Reality {
		realityGen, err = tdtls.GenerateRealityConfig(tdtls.GenRealityConfigParams{
			SNI:            opts.SNI,
			Dest:           net.JoinHostPort(opts.SNI, "443"),
			Server:         opts.Host.String(),
			Port:           int(opts.Port),
			NodeID:         opts.NodeID,
			Label:          opts.Label,
			ExistingPSKHex: gen.PSKHex,
		})
		if err != nil {
			return err
		}
		defer clear(realityGen.RealityJSON)
		defer clear(realityGen.ClientJSON)
		clientJSON = realityGen.ClientJSON
	}
	info, self, err := installerImage()
	if err != nil {
		return err
	}
	defer self.Close()
	unitBody := renderTLSUnit(opts.Port, wanDev)
	if opts.Reality {
		unitBody = renderTLSUnitV3(opts.Port, wanDev)
	}
	pskBody := []byte(gen.PSKHex + "\n")
	defer clear(pskBody)
	membersBody, err := encodeEmptyMembersFile()
	if err != nil {
		return err
	}
	m := tlsRegistry{
		Schema:      1,
		ID:          newID(),
		Host:        opts.Host.String(),
		Port:        opts.Port,
		SNI:         opts.SNI,
		WanDev:      wanDev,
		Current:     info,
		CertHash:    digest(gen.CertPEM),
		KeyHash:     digest(gen.KeyPEM),
		PSKHash:     digest(pskBody),
		UnitHash:    digest([]byte(unitBody)),
		ClientHash:  digest(clientJSON),
		MembersHash: digest(membersBody),
	}
	if opts.Reality {
		m.RealityHash = digest(realityGen.RealityJSON)
		m.RealityPublicKey = realityGen.PublicKeyB64
		m.RealityShortID = realityGen.ShortID
	}
	regBytes, err := encode(m)
	if err != nil {
		return err
	}
	if _, err = parseTLSRegistry(regBytes); err != nil {
		return err
	}
	tx := new(staged)
	committed := false
	defer func() {
		if !committed {
			tx.rollback()
			for _, p := range tx.files {
				if !absent(p) {
					err = recovery
					return
				}
			}
		}
	}()
	if err = makeFolder(tlsConfigDir, 0700, tx); err != nil {
		return err
	}
	if err = makeFolder(tlsImagesDir, 0755, tx); err != nil {
		return err
	}
	files := []struct {
		dst  string
		r    io.Reader
		mode os.FileMode
	}{
		{tlsCertPath, bytes.NewReader(gen.CertPEM), 0644},
		{tlsKeyPath, bytes.NewReader(gen.KeyPEM), 0600},
		{tlsPSKPath, bytes.NewReader(pskBody), 0600},
		{tlsClientPath, bytes.NewReader(clientJSON), 0600},
		{tlsMembersPath, bytes.NewReader(membersBody), 0600},
		{tlsRegistryPath, bytes.NewReader(regBytes), 0600},
		{tlsImagePath(info), self, 0755},
		{tlsUnitPath, strings.NewReader(unitBody), 0644},
	}
	if opts.Reality {
		files = append(files, struct {
			dst  string
			r    io.Reader
			mode os.FileMode
		}{tlsRealityPath, bytes.NewReader(realityGen.RealityJSON), 0600})
	}
	for _, v := range files {
		if err = tx.put(v.dst, v.r, v.mode); err != nil {
			return errors.New("STAGING: could not write managed AnyTLS files")
		}
	}
	if err = os.Symlink(info.filename(), tlsServiceBin); err != nil {
		return err
	}
	tx.files = append(tx.files, tlsServiceBin)
	for _, d := range []string{tlsConfigDir, tlsImagesDir, filepath.Dir(tlsUnitPath)} {
		if err = syncDir(d); err != nil {
			return err
		}
	}
	committed = true
	if _, err = ctl("daemon-reload"); err == nil {
		if _, _, err = readTLSDeployment(); err == nil {
			if err = os.Symlink(tlsUnitPath, tlsBootLink); err == nil {
				if err = syncDir(wantsDir); err == nil {
					if _, err = ctl("daemon-reload"); err == nil {
						_ = ensureTLSNetworkTuning()
						err = restartTLSAndCheck(info, opts.Port)
					}
				}
			}
		}
	}
	if err != nil {
		if cleanupErr := removeTLSDeployment(m); cleanupErr != nil {
			return recovery
		}
		return errors.New("INSTALL_TLS_ROLLED_BACK: activation failed; removed attempt and verified absence")
	}
	_ = ensureTLSFirewall(opts.Port)
	return nil
}

func manageTLS(args []string) error {
	if len(args) == 0 {
		return usage
	}
	action := args[0]
	var (
		opts      tlsInstallOpts
		expect    string
		receipt   string
		realSNI   string
		memberCmd tlsMemberCmd
		err       error
	)
	switch action {
	case "status-tls", "verify-tls":
		if len(args) != 1 {
			return usage
		}
	case "plan-tls", "install-tls":
		if opts, err = parseTLSInstall(args[1:]); err != nil {
			return err
		}
	case "enable-reality-tls":
		if expect, realSNI, err = parseEnableReality(args); err != nil {
			return err
		}
	case "claim-tls", "ack-tls", "restart-tls", "upgrade-tls", "rollback-tls", "uninstall-tls":
		if expect, receipt, err = parseTLSChange(args); err != nil {
			return err
		}
	case "list-tls-members", "issue-tls-member", "revoke-tls-member", "rotate-tls-member-sub", "prune-tls-member":
		if memberCmd, err = parseTLSMemberCmd(args); err != nil {
			return err
		}
		expect = memberCmd.Expect
	default:
		return usage
	}
	if err = systemBase(); err != nil {
		return err
	}
	syscall.Umask(0022)
	if action != "status-tls" && action != "verify-tls" && action != "plan-tls" {
		unlock, e := lockManager()
		if e != nil {
			return e
		}
		defer unlock()
		// A disappearing SSH session must not skip commit or rollback.
		signal.Ignore(syscall.SIGHUP, syscall.SIGPIPE)
	}

	switch action {
	case "status-tls", "verify-tls":
		if absent(tlsRegistryPath) {
			if err = freeTLSLayout(); err != nil {
				return err
			}
			return printTLSReport(tlsReport{State: "absent"})
		}
		return showTLSReport()

	case "plan-tls":
		if err = freeTLSLayout(); err != nil {
			return err
		}
		if tcpPortBusy(opts.Port) {
			return errors.New("PORT_BUSY: chosen TCP port is already in use")
		}
		wanDev := resolveWanDev(opts.WanDev)
		return printTLSReport(tlsReport{
			State:           "planned",
			Mode:            "tls",
			Host:            opts.Host.String(),
			Port:            opts.Port,
			SNI:             opts.SNI,
			WanDev:          wanDev,
			Version:         release,
			BbrEnabled:            detectBbrEnabled(),
			SupportsMembers:       true,
			SupportsSubscriptions: true,
			MaxMembers:            tlsMaxMembers,
			SupportsReality:       true,
		})

	case "install-tls":
		if err = installTLS(opts); err != nil {
			return err
		}
		return showTLSReport()
	}

	m, certSHA256, err := readTLSDeployment()
	if err != nil {
		return err
	}
	if action == "rollback-tls" && expect == "" {
		// Legacy bare CLI rollback-tls: recover pending, roll back to previous,
		// or remove a single-version deployment cleanly without touching SSH/WG.
		if m.Pending != nil {
			if err = resumeTLSCurrent(m); err != nil {
				return err
			}
			return showTLSReport()
		}
		if m.Previous != nil {
			if err = replaceTLSImage(m, true); err != nil {
				return err
			}
			return showTLSReport()
		}
		if err = removeTLSDeployment(m); err != nil {
			return recovery
		}
		return printTLSReport(tlsReport{State: "absent"})
	}

	if m.stamp() != expect {
		return stale
	}
	if m.Pending != nil && action != "rollback-tls" {
		return recovery
	}
	switch action {
	case "claim-tls":
		if m.ClientHash == "" {
			return errors.New("NO_PENDING_CLIENT")
		}
		st, e := os.Stdout.Stat()
		if e != nil || st.Mode()&os.ModeCharDevice != 0 {
			return errors.New("PIPE_REQUIRED: client material cannot be printed to the terminal")
		}
		data, e := trustedFile(tlsClientPath, 0600, 16384, m.ClientHash)
		if e != nil {
			return e
		}
		defer clear(data)
		_, e = os.Stdout.Write(data)
		return e

	case "ack-tls":
		if m.ClientHash == "" {
			return errors.New("NO_PENDING_CLIENT")
		}
		if receipt != m.ClientHash {
			return errors.New("BAD_RECEIPT")
		}
		if err = finishTLSClaim(m); err != nil {
			return err
		}
		return showTLSReport()

	case "restart-tls":
		if !tlsBootOwned() {
			return unsafeState
		}
		if err = restartTLSAndCheck(m.Current, m.Port); err != nil {
			return err
		}
		return showTLSReport()

	case "enable-reality-tls":
		if err = enableRealityTLS(m, realSNI); err != nil {
			return err
		}
		return showTLSReport()

	case "upgrade-tls":
		if err = replaceTLSImage(m, false); err != nil {
			return err
		}
		return showTLSReport()

	case "rollback-tls":
		if m.Pending != nil {
			if err = resumeTLSCurrent(m); err != nil {
				return err
			}
		} else {
			if err = replaceTLSImage(m, true); err != nil {
				return err
			}
		}
		return showTLSReport()

	case "list-tls-members", "issue-tls-member", "revoke-tls-member", "rotate-tls-member-sub", "prune-tls-member":
		return handleTLSMemberAction(memberCmd, m, certSHA256)

	case "uninstall-tls":
		if err = uninstallTLS(m); err != nil {
			return err
		}
		return printTLSReport(tlsReport{State: "absent"})

	default:
		return usage
	}
}
