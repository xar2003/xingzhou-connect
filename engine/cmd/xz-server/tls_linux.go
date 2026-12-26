//go:build linux

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/xar2003/xingzhou-connect/engine/internal/tdtls"
)

func tlsImagePath(i image) string { return tlsImagesDir + "/" + i.filename() }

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
	for _, path := range []string{tlsConfigDir, tlsImagesDir, tlsUnitPath, tlsBootLink, tlsUnitPath + ".d"} {
		if !absent(path) {
			return errors.New("CONFLICT: existing xingzhou-tls deployment or unit")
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

func readTLSDeployment() (tlsRegistry, error) {
	fail := func() (tlsRegistry, error) { return tlsRegistry{}, unsafeState }
	if !ownedDir(tlsConfigDir, 0700) || !ownedDir(tlsImagesDir, 0755) || !absent(tlsUnitPath+".d") || (!absent(tlsBootLink) && !tlsBootOwned()) {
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
	if _, err := trustedFile(tlsCertPath, 0644, 16384, m.CertHash); err != nil {
		return fail()
	}
	if _, err := trustedFile(tlsKeyPath, 0600, 16384, m.KeyHash); err != nil {
		return fail()
	}
	if _, err := trustedFile(tlsPSKPath, 0600, 256, m.PSKHash); err != nil {
		return fail()
	}
	if _, err := trustedFile(tlsUnitPath, 0644, 16384, m.UnitHash); err != nil {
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
	if err != nil || !tlsUnitOwned(u) {
		return fail()
	}
	return m, nil
}

func tlsRunning(u map[string]string, i image, port uint16) (int, bool) {
	pid, e := strconv.Atoi(u["MainPID"])
	if e != nil || pid < 2 || !tlsUnitOwned(u) || u["ActiveState"] != "active" || u["SubState"] != "running" {
		return 0, false
	}
	exe, e := os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe")
	if e != nil || exe != tlsImagePath(i) || !ownsTCP(pid, port) {
		return 0, false
	}
	return pid, true
}

func removeTLSDeployment(m tlsRegistry) error {
	_, _ = ctl("stop", tlsServiceName)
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
	for _, p := range []string{tlsCertPath, tlsKeyPath, tlsPSKPath, tlsClientPath, tlsRegistryPath, tlsConfigDir} {
		_ = os.Remove(p)
	}
	_ = syncDir(filepath.Dir(tlsImagesDir))
	_ = syncDir(filepath.Dir(tlsConfigDir))
	return freeTLSLayout()
}

func manageTLS(args []string) error {
	if len(args) == 0 {
		return usage
	}
	if err := systemBase(); err != nil {
		return err
	}
	syscall.Umask(0022)
	action := args[0]
	if action != "verify-tls" {
		unlock, err := lockManager()
		if err != nil {
			return err
		}
		defer unlock()
		signal.Ignore(syscall.SIGHUP, syscall.SIGPIPE)
	}

	switch action {
	case "install-tls":
		opts, err := parseTLSInstall(args[1:])
		if err != nil {
			return err
		}
		if err := freeTLSLayout(); err != nil {
			return err
		}
		if tcpPortBusy(opts.Port) {
			return errors.New("PORT_BUSY: chosen TCP port is already in use")
		}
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
		info, self, err := installerImage()
		if err != nil {
			return err
		}
		defer self.Close()
		unitBody := renderTLSUnit(opts.Port, opts.WanDev)
		pskBody := []byte(gen.PSKHex + "\n")
		defer clear(pskBody)
		m := tlsRegistry{
			Schema:   1,
			ID:       newID(),
			Host:     opts.Host.String(),
			Port:     opts.Port,
			SNI:      opts.SNI,
			WanDev:   opts.WanDev,
			Current:  info,
			CertHash: digest(gen.CertPEM),
			KeyHash:  digest(gen.KeyPEM),
			PSKHash:  digest(pskBody),
			UnitHash: digest([]byte(unitBody)),
		}
		regBytes, err := encode(m)
		if err != nil {
			return err
		}
		tx := new(staged)
		committed := false
		defer func() {
			if !committed {
				tx.rollback()
			}
		}()
		if err := makeFolder(tlsConfigDir, 0700, tx); err != nil {
			return err
		}
		if err := makeFolder(tlsImagesDir, 0755, tx); err != nil {
			return err
		}
		for _, v := range []struct {
			dst  string
			r    io.Reader
			mode os.FileMode
		}{
			{tlsCertPath, bytes.NewReader(gen.CertPEM), 0644},
			{tlsKeyPath, bytes.NewReader(gen.KeyPEM), 0600},
			{tlsPSKPath, bytes.NewReader(pskBody), 0600},
			{tlsClientPath, bytes.NewReader(gen.ClientJSON), 0600},
			{tlsRegistryPath, bytes.NewReader(regBytes), 0600},
			{tlsImagePath(info), self, 0755},
			{tlsUnitPath, strings.NewReader(unitBody), 0644},
		} {
			if err := tx.put(v.dst, v.r, v.mode); err != nil {
				return errors.New("STAGING: could not write managed AnyTLS files")
			}
		}
		if err := os.Symlink(info.filename(), tlsServiceBin); err != nil {
			return err
		}
		tx.files = append(tx.files, tlsServiceBin)
		for _, d := range []string{tlsConfigDir, tlsImagesDir, filepath.Dir(tlsUnitPath)} {
			if err := syncDir(d); err != nil {
				return err
			}
		}
		committed = true
		if _, err = ctl("daemon-reload"); err == nil {
			if _, err = readTLSDeployment(); err == nil {
				if err = os.Symlink(tlsUnitPath, tlsBootLink); err == nil {
					if err = syncDir(wantsDir); err == nil {
						if _, err = ctl("daemon-reload"); err == nil {
							if _, err = ctl("restart", tlsServiceName); err == nil {
								time.Sleep(1100 * time.Millisecond)
								u, uerr := getTLSUnit()
								if uerr != nil {
									err = uerr
								} else if _, ok := tlsRunning(u, info, opts.Port); !ok {
									err = startupFailed
								}
							}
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
		return json.NewEncoder(os.Stdout).Encode(tlsReport{
			State:      "ready",
			ID:         m.ID,
			Host:       m.Host,
			Port:       m.Port,
			SNI:        m.SNI,
			CertSHA256: gen.CertSHA256,
			Version:    m.Current.Version,
			SHA256:     m.Current.SHA256,
			Active:     true,
			Enabled:    true,
		})

	case "verify-tls":
		if len(args) != 1 {
			return usage
		}
		if absent(tlsRegistryPath) {
			if err := freeTLSLayout(); err != nil {
				return err
			}
			return json.NewEncoder(os.Stdout).Encode(tlsReport{State: "absent"})
		}
		m, err := readTLSDeployment()
		if err != nil {
			return err
		}
		u, err := getTLSUnit()
		if err != nil || !tlsUnitOwned(u) {
			return unsafeState
		}
		pid, ok := tlsRunning(u, m.Current, m.Port)
		enabled := tlsBootOwned() && u["UnitFileState"] == "enabled"
		state := "stopped"
		if ok && enabled {
			state = "ready"
		}
		return json.NewEncoder(os.Stdout).Encode(tlsReport{
			State:   state,
			ID:      m.ID,
			Host:    m.Host,
			Port:    m.Port,
			SNI:     m.SNI,
			Version: m.Current.Version,
			SHA256:  m.Current.SHA256,
			Active:  ok,
			Enabled: enabled,
			PID:     pid,
		})

	case "rollback-tls":
		if len(args) != 1 {
			return usage
		}
		m, err := readTLSDeployment()
		if err != nil {
			return err
		}
		if m.Previous == nil {
			// Single-version deployment: stop and remove xingzhou-tls cleanly without
			// touching SSH 22 or xingzhou-connect.service.
			if err := removeTLSDeployment(m); err != nil {
				return recovery
			}
			return json.NewEncoder(os.Stdout).Encode(tlsReport{State: "absent"})
		}
		prev := *m.Previous
		temp := filepath.Join(tlsImagesDir, ".next-"+newID())
		if err := os.Symlink(prev.filename(), temp); err != nil {
			return recovery
		}
		if err := os.Rename(temp, tlsServiceBin); err != nil {
			_ = os.Remove(temp)
			return recovery
		}
		_ = syncDir(tlsImagesDir)
		if _, err := ctl("restart", tlsServiceName); err != nil {
			return recovery
		}
		time.Sleep(1100 * time.Millisecond)
		u, err := getTLSUnit()
		if err != nil {
			return recovery
		}
		pid, ok := tlsRunning(u, prev, m.Port)
		if !ok {
			return recovery
		}
		old := m.Current
		m.Current = prev
		m.Previous = &old
		m.Pending = nil
		regBytes, err := encode(m)
		if err != nil {
			return recovery
		}
		tmp := filepath.Join(tlsConfigDir, ".next-"+newID())
		t := new(staged)
		defer t.rollback()
		if err := t.put(tmp, bytes.NewReader(regBytes), 0600); err != nil {
			return recovery
		}
		if err := os.Rename(tmp, tlsRegistryPath); err != nil {
			return recovery
		}
		_ = syncDir(tlsConfigDir)
		return json.NewEncoder(os.Stdout).Encode(tlsReport{
			State:   "ready",
			ID:      m.ID,
			Host:    m.Host,
			Port:    m.Port,
			SNI:     m.SNI,
			Version: m.Current.Version,
			SHA256:  m.Current.SHA256,
			Active:  true,
			Enabled: tlsBootOwned() && u["UnitFileState"] == "enabled",
			PID:     pid,
		})

	default:
		return usage
	}
}
