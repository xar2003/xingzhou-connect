package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/xar2003/xingzhou-connect/engine/internal/gateway"
)

var startupFailed = errors.New("START_FAILED: could not verify the active image, privileges, UDP socket and enabled state")

// Match the port to a socket held by the actual MainPID, not to an unrelated
// listener. In a LAN deployment also verify the exact local IPv4 address.
func ownsUDP(pid int, c gateway.Config) bool {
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
	data, e := os.ReadFile("/proc/net/udp")
	if e != nil {
		return false
	}
	addr := "00000000"
	if c.TrialSource.IsValid() {
		b := c.Host.As4()
		addr = fmt.Sprintf("%02X%02X%02X%02X", b[3], b[2], b[1], b[0])
	}
	dest := fmt.Sprintf("%s:%04X", addr, c.Port)
	for _, l := range strings.Split(string(data), "\n") {
		f := strings.Fields(l)
		if len(f) >= 10 && f[1] == dest && sockets["socket:["+f[9]+"]"] {
			return true
		}
	}
	return false
}
func running(u map[string]string, i image, c gateway.Config) (int, bool) {
	pid, e := strconv.Atoi(u["MainPID"])
	if e != nil || pid < 2 || !unitOwned(u) || u["ActiveState"] != "active" || u["SubState"] != "running" {
		return 0, false
	}
	status, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil || !restrictedService(status) {
		return 0, false
	}
	exe, e := os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe")
	if e != nil || exe != i.path() || !ownsUDP(pid, c) {
		return 0, false
	}
	return pid, true
}
func healthy(i image, c gateway.Config) (int, bool) {
	u, e := getUnit()
	if e != nil || !bootOwned() || u["UnitFileState"] != "enabled" {
		return 0, false
	}
	return running(u, i, c)
}
func restartAndCheck(i image, c gateway.Config) error {
	if !bootOwned() || confirmImage(i) != nil {
		return unsafeState
	}
	link, e := os.Readlink(serviceBin)
	u, err := getUnit()
	if e != nil || link != i.filename() || err != nil || !unitOwned(u) {
		return unsafeState
	}
	if _, err = ctl("restart", serviceName); err != nil {
		return startupFailed
	}
	pid, ok := healthy(i, c)
	if !ok {
		return startupFailed
	}
	time.Sleep(1100 * time.Millisecond)
	if p, ok := healthy(i, c); !ok || p != pid {
		return startupFailed
	}
	return nil
}
func showReport() error {
	m, c, err := readDeployment()
	if err != nil {
		return err
	}
	u, e := getUnit()
	if e != nil || (m.Pending == nil && !unitOwned(u)) || (m.Pending != nil && !unitOwnedPending(u)) {
		return unsafeState
	}
	pid, ok := running(u, m.Current, c)
	r := report{State: "stopped", ID: m.ID, Stamp: m.stamp(), Mode: c.Mode, Host: c.Host.String(), Port: c.Port,
		Version: m.Current.Version, SHA256: m.Current.SHA256, Active: ok, Enabled: bootOwned() && u["UnitFileState"] == "enabled",
		CanClaim: m.ClientHash != "", PID: pid, Recoverable: m.Pending != nil}
	if c.TrialSource.IsValid() {
		r.Source = c.TrialSource.String()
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
	return printReport(r)
}
func stopOwned() error {
	u, e := getUnit()
	if e != nil || !unitOwnedPending(u) {
		return unsafeState
	}
	if _, e = ctl("stop", serviceName); e != nil {
		return recovery
	}
	u, e = getUnit()
	if e != nil || u["MainPID"] != "0" || !unitOwnedPending(u) || u["ActiveState"] != "inactive" && u["ActiveState"] != "failed" {
		return recovery
	}
	if u["ActiveState"] == "failed" {
		if _, e = ctl("reset-failed", serviceName); e != nil {
			return recovery
		}
	}
	return nil
}
func removeImage(i image) error {
	if e := confirmImage(i); e != nil {
		return e
	}
	if err := os.Remove(i.path()); err != nil {
		return err
	}
	return syncDir(imagesDir)
}
func resumeCurrent(m registry, c gateway.Config) error {
	if m.Pending == nil {
		return unsafeState
	}
	if stopOwned() != nil {
		return recovery
	}
	unitBody, err := trustedFile(unitPath, 0644, 16384, "")
	if err != nil {
		return recovery
	}
	if digest(unitBody) != m.UnitHash {
		if writeUnitFile(m.UnitHash) != nil {
			return recovery
		}
	} else if u, e := getUnit(); e != nil || u["NeedDaemonReload"] != "no" {
		if _, e := ctl("daemon-reload"); e != nil {
			return recovery
		}
	}
	if selectImage(m.Current) != nil || restartAndCheck(m.Current, c) != nil {
		return recovery
	}
	candidate := *m.Pending
	aborted, err := m.abortPending()
	if err != nil || saveRegistry(aborted) != nil {
		return recovery
	}
	if (aborted.Previous == nil || candidate != *aborted.Previous) && removeImage(candidate) != nil {
		return recovery
	}
	if _, _, err := readDeployment(); err != nil {
		return recovery
	}
	return nil
}
func replaceImage(m registry, c gateway.Config, rollback bool) error {
	if !bootOwned() {
		return unsafeState
	}
	if m.Pending != nil {
		if !rollback {
			return recovery
		}
		return resumeCurrent(m, c)
	}
	if !rollback {
		if _, ok := healthy(m.Current, c); !ok {
			return errors.New("UNHEALTHY: upgrade requires a working baseline")
		}
	}
	var pending registry
	var err error
	if rollback {
		if m.Previous == nil {
			return errors.New("NO_ROLLBACK: no previous image")
		}
		pending, err = m.beginRollback()
		if err != nil {
			return err
		}
	} else {
		info, src, e := installerImage()
		if e != nil {
			return e
		}
		defer src.Close()
		targetUnit := currentUnitHash()
		if info == m.Current && m.UnitHash == targetUnit {
			return nil
		}
		if m.Previous != nil && info.SHA256 == m.Previous.SHA256 {
			return errors.New("USE_ROLLBACK: this build is the previous image")
		}
		tx := new(staged)
		if tx.put(info.path(), src, 0755) != nil || confirmImage(info) != nil || syncDir(imagesDir) != nil {
			tx.rollback()
			return errors.New("STAGING: candidate failed integrity verification")
		}
		pending, err = m.beginUpgrade(info, targetUnit)
		if err != nil {
			tx.rollback()
			return err
		}
	}
	if saveRegistry(pending) != nil {
		return recovery
	}
	// The invariant above makes a failed unit or binary activation reversible
	// with the last good unit template, binary, credential, and client identity.
	if pending.PendingUnitHash != "" {
		if writeUnitFile(pending.PendingUnitHash) != nil {
			if resumeCurrent(pending, c) != nil {
				return recovery
			}
			return errors.New("UPDATE_ROLLED_BACK: unit update failed; previous image verified and restored")
		}
	}
	candidate := *pending.Pending
	if selectImage(candidate) != nil || restartAndCheck(candidate, c) != nil {
		if resumeCurrent(pending, c) != nil {
			return recovery
		}
		return errors.New("UPDATE_ROLLED_BACK: startup failed; previous image verified and restored")
	}
	next, e := pending.commit()
	if e != nil || saveRegistry(next) != nil {
		return recovery
	}
	if m.Previous != nil && *m.Previous != next.Current && removeImage(*m.Previous) != nil {
		return recovery
	}
	if _, _, e = readDeployment(); e != nil {
		return recovery
	}
	return nil
}
func uninstall(expected registry) error {
	// There is deliberately no general-purpose recursive removal. Unexpected
	// files, mismatched hashes or unmanaged fragments stop before the unit.
	m, _, e := readDeployment()
	if e != nil || m.stamp() != expected.stamp() {
		return unsafeState
	}
	if e = stopOwned(); e != nil {
		return e
	}
	if !absent(bootLink) {
		if !bootOwned() || os.Remove(bootLink) != nil || syncDir(wantsDir) != nil {
			return recovery
		}
	}
	if os.Remove(unitPath) != nil || syncDir(filepath.Dir(unitPath)) != nil {
		return recovery
	}
	if _, e = ctl("daemon-reload"); e != nil {
		return recovery
	}
	u, err := getUnit()
	if err != nil || u["LoadState"] != "not-found" || u["ActiveState"] != "inactive" {
		return recovery
	}
	if os.Remove(serviceBin) != nil {
		return recovery
	}
	for _, i := range m.images() {
		if removeImage(i) != nil {
			return recovery
		}
	}
	if os.Remove(imagesDir) != nil {
		return recovery
	}
	if m.ClientHash != "" && os.Remove(pendingClient) != nil {
		return recovery
	}
	for _, p := range []string{serviceConfig, registryPath, configDir} {
		if os.Remove(p) != nil {
			return recovery
		}
	}
	if syncDir(filepath.Dir(imagesDir)) != nil || syncDir(filepath.Dir(configDir)) != nil {
		return recovery
	}
	if freeLayout() != nil {
		return recovery
	}
	return nil
}
