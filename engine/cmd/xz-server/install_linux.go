package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// No shell or inherited systemctl environment in the privileged helper.
func ctl(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 42*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, "/usr/bin/systemctl", args...)
	c.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "SYSTEMD_PAGER=", "SYSTEMD_COLORS=0"}
	c.Dir = "/"
	b, e := c.Output()
	return strings.TrimSpace(string(b)), e
}
func systemBase() error {
	if os.Geteuid() != 0 {
		return errors.New("SUDO_REQUIRED: use sudo on the target host")
	}
	if info, e := os.Stat("/run/systemd/system"); e != nil || !info.IsDir() {
		return errors.New("SYSTEMD_REQUIRED")
	}
	out, e := ctl("--version")
	f := strings.Fields(out)
	if e != nil || len(f) < 2 {
		return errors.New("SYSTEMD_REQUIRED")
	}
	v, _ := strconv.Atoi(f[1])
	if v < 247 {
		return errors.New("SYSTEMD_REQUIRED: version 247 or newer")
	}
	for _, p := range []string{"/run", "/etc", "/etc/systemd", "/etc/systemd/system", wantsDir, "/usr", "/usr/local", "/usr/local/lib"} {
		if !ownedDir(p, 0) {
			return errors.New("UNSAFE_DIRECTORY: system directories must be local and owned by root")
		}
	}
	return nil
}
func getUnit() (map[string]string, error) {
	const fields = "LoadState,ActiveState,SubState,MainPID,FragmentPath,DropInPaths,NeedDaemonReload,UnitFileState,Names"
	raw, e := ctl("show", "--property="+fields, serviceName)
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
func unitOwned(u map[string]string) bool {
	return u["LoadState"] == "loaded" && u["FragmentPath"] == unitPath && u["DropInPaths"] == "" && u["NeedDaemonReload"] == "no" && u["Names"] == serviceName
}
func unitOwnedPending(u map[string]string) bool {
	return u["LoadState"] == "loaded" && u["FragmentPath"] == unitPath && u["DropInPaths"] == "" && u["Names"] == serviceName
}
func freeLayout() error {
	for _, path := range []string{configDir, imagesDir, unitPath, bootLink, unitPath + ".d", "/run/systemd/system/" + serviceName + ".d", "/usr/lib/systemd/system/" + serviceName + ".d"} {
		if !absent(path) {
			return errors.New("CONFLICT: existing deployment, unit or override")
		}
	}
	u, e := getUnit()
	if e != nil {
		return e
	}
	if u["LoadState"] != "not-found" || u["ActiveState"] != "inactive" {
		return errors.New("CONFLICT: existing systemd unit")
	}
	return nil
}
func portBusy(port uint16) bool {
	for _, p := range []string{"/proc/net/udp", "/proc/net/udp6"} {
		raw, e := os.ReadFile(p)
		if e != nil {
			if p == "/proc/net/udp6" && errors.Is(e, fs.ErrNotExist) {
				continue
			}
			return true
		}
		for _, l := range strings.Split(string(raw), "\n") {
			f := strings.Fields(l)
			if len(f) > 1 && strings.HasSuffix(f[1], fmt.Sprintf(":%04X", port)) {
				return true
			}
		}
	}
	return false
}
func preflight(t target) error {
	if e := freeLayout(); e != nil {
		return e
	}
	if t.Source.IsValid() {
		matched := false
		addrs, e := net.InterfaceAddrs()
		if e != nil {
			return e
		}
		for _, a := range addrs {
			p, e := netip.ParsePrefix(a.String())
			if e != nil {
				continue
			}
			if p.Addr() == t.Source {
				return errors.New("LAN_LOCAL_SOURCE")
			}
			if p.Addr() == t.Opt.Host && p.Contains(t.Source) && p.Bits() >= 8 && p.Bits() <= 30 {
				matched = true
			}
		}
		if !matched {
			return errors.New("LAN_PATH: the private address and allowed client must be on the same local network")
		}
	}
	if portBusy(t.Opt.Port) {
		return errors.New("PORT_BUSY: choose a free UDP port")
	}
	return nil
}
func manageServer(args []string) error {
	if len(args) == 0 {
		return usage
	}
	action := args[0]
	if action == "version" || action == "serve" {
		return usage
	}
	var targetSpec target
	var expect, receipt string
	var err error
	switch action {
	case "status":
		if len(args) != 1 {
			return usage
		}
	case "plan", "install":
		if targetSpec, err = parseTarget(args[1:]); err != nil {
			return err
		}
	default:
		if expect, receipt, err = parseChange(args); err != nil {
			return err
		}
	}
	if err = systemBase(); err != nil {
		return err
	}
	syscall.Umask(0022)
	if action != "status" && action != "plan" {
		unlock, e := lockManager()
		if e != nil {
			return e
		}
		defer unlock()
		// A disappearing SSH session must not skip commit or rollback.
		signal.Ignore(syscall.SIGHUP, syscall.SIGPIPE)
	}
	if action == "install" || action == "plan" {
		if err = preflight(targetSpec); err != nil {
			return err
		}
		if action == "plan" {
			r := report{State: "planned", Mode: targetSpec.Opt.Mode, Host: targetSpec.Opt.Host.String(), Port: targetSpec.Opt.Port, Version: release}
			if targetSpec.Source.IsValid() {
				r.Source = targetSpec.Source.String()
			}
			return printReport(r)
		}
		if err = install(targetSpec); err != nil {
			return err
		}
		return showReport()
	}
	if action == "status" && absent(registryPath) {
		if err = freeLayout(); err != nil {
			return err
		}
		return printReport(report{State: "absent"})
	}
	m, c, err := readDeployment()
	if err != nil {
		return err
	}
	if action == "status" {
		return showReport()
	}
	if m.stamp() != expect {
		return stale
	}
	if m.Pending != nil && action != "rollback" {
		return recovery
	}
	switch action {
	case "claim", "ack":
		if m.ClientHash == "" {
			return errors.New("NO_PENDING_CLIENT")
		}
		if action == "claim" {
			st, e := os.Stdout.Stat()
			if e != nil || st.Mode()&os.ModeCharDevice != 0 {
				return errors.New("PIPE_REQUIRED: client material cannot be printed to the terminal")
			}
			data, e := trustedFile(pendingClient, 0600, 8192, m.ClientHash)
			if e != nil {
				return e
			}
			defer clear(data)
			_, e = os.Stdout.Write(data)
			return e
		}
		if receipt != m.ClientHash {
			return errors.New("BAD_RECEIPT")
		}
		if err = finishClaim(m); err != nil {
			return err
		}
	case "restart":
		if !bootOwned() {
			return unsafeState
		}
		if err = restartAndCheck(m.Current, c); err != nil {
			return err
		}
	case "upgrade", "rollback":
		if err = replaceImage(m, c, action == "rollback"); err != nil {
			return err
		}
	case "uninstall":
		if err = uninstall(m); err != nil {
			return err
		}
		return printReport(report{State: "absent"})
	default:
		return usage
	}
	return showReport()
}
func install(t target) (err error) {
	c, cli, err := t.generate()
	if err != nil {
		return err
	}
	defer clear(cli)
	conf, err := encode(c)
	if err != nil {
		return err
	}
	defer clear(conf)
	info, self, err := installerImage()
	if err != nil {
		return err
	}
	defer self.Close()
	m := registry{Schema: 1, ID: newID(), Current: info, UnitHash: digest([]byte(unit)), ConfigHash: digest(conf), ClientHash: digest(cli)}
	raw, err := encode(m)
	if err != nil {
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
	if err = makeFolder(configDir, 0700, tx); err != nil {
		return err
	}
	if err = makeFolder(imagesDir, 0755, tx); err != nil {
		return err
	}
	for _, v := range []struct {
		dst    string
		reader io.Reader
		mode   os.FileMode
	}{
		{serviceConfig, bytes.NewReader(conf), 0600},
		{pendingClient, bytes.NewReader(cli), 0600},
		{registryPath, bytes.NewReader(raw), 0600},
		{info.path(), self, 0755},
		{unitPath, strings.NewReader(unit), 0644},
	} {
		if err = tx.put(v.dst, v.reader, v.mode); err != nil {
			return errors.New("STAGING: could not write managed files")
		}
	}
	if err = os.Symlink(info.filename(), serviceBin); err != nil {
		return err
	}
	tx.files = append(tx.files, serviceBin)
	for _, dir := range []string{configDir, imagesDir, filepath.Dir(unitPath)} {
		if err = syncDir(dir); err != nil {
			return err
		}
	}
	// Validate the actual fragment and drop-ins before enabling or starting.
	committed = true
	if _, err = ctl("daemon-reload"); err == nil {
		if _, _, err = readDeployment(); err == nil {
			if err = os.Symlink(unitPath, bootLink); err == nil {
				if err = syncDir(wantsDir); err == nil {
					if _, err = ctl("daemon-reload"); err == nil {
						err = restartAndCheck(info, c)
					}
				}
			}
		}
	}
	if err != nil {
		if cleanupErr := uninstall(m); cleanupErr != nil {
			return recovery
		}
		return errors.New("INSTALL_ROLLED_BACK: activation failed; removed this attempt and verified absence")
	}
	return nil
}
