package main

import (
	"context"
	"errors"
	"fmt"
	"github.com/xar2003/xingzhou-connect/engine/internal/gateway"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func ctl(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, "/usr/bin/systemctl", args...)
	c.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "SYSTEMD_PAGER="}
	c.Dir = "/"
	out, e := c.Output()
	return strings.TrimSpace(string(out)), e
}

func busy(port uint16) bool {
	for _, path := range []string{"/proc/net/udp", "/proc/net/udp6"} {
		raw, e := os.ReadFile(path)
		if e != nil {
			if path == "/proc/net/udp6" && errors.Is(e, fs.ErrNotExist) {
				continue
			}
			return true
		}
		for _, line := range strings.Split(string(raw), "\n") {
			f := strings.Fields(line)
			if len(f) > 1 && strings.HasSuffix(f[1], fmt.Sprintf(":%04X", port)) {
				return true
			}
		}
	}
	return false
}
func preflight(o gateway.Options) error {
	if err := o.Check(); err != nil {
		return err
	}
	if _, e := os.Stat("/run/systemd/system"); e != nil {
		return errors.New("a systemd host is required")
	}
	data, e := ctl("--version")
	fields := strings.Fields(data)
	if e != nil || len(fields) < 2 {
		return errors.New("cannot identify systemd")
	}
	version, _ := strconv.Atoi(fields[1])
	if version < 247 {
		return errors.New("systemd 247 or newer required")
	}
	if busy(o.Port) {
		return errors.New("UDP port occupied or unavailable")
	}
	if e = production(o).vacant(); e != nil {
		return e
	}
	for _, path := range []string{filepath.Dir(serviceConfig), filepath.Dir(serviceBin), "/etc/systemd/system/" + title + ".service.d"} {
		if _, e = os.Lstat(path); !errors.Is(e, fs.ErrNotExist) {
			return errors.New("dedicated directory exists; manual review required")
		}
	}
	for _, dir := range []string{"/etc", "/etc/systemd", "/etc/systemd/system", "/usr/local", "/usr/local/lib"} {
		info, e := os.Lstat(dir)
		if e != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != 0 {
			return errors.New("unsafe or missing system directory")
		}
	}
	current, e := ctl("show", "--property=LoadState", "--value", title+".service")
	if e != nil || current != "not-found" {
		return errors.New("unit exists or cannot verify systemd status")
	}
	return nil
}

func install(o gateway.Options) (err error) {
	if os.Geteuid() != 0 {
		return errors.New("install requires sudo")
	}
	syscall.Umask(0022)
	p := production(o)
	tx := new(staged)
	preserve := false
	defer func() {
		if !preserve {
			tx.rollback()
		}
	}()
	if err = makeFolder(filepath.Dir(p.config), 0700, tx); err != nil {
		return err
	}
	if err = makeFolder(filepath.Dir(p.bin), 0755, tx); err != nil {
		return err
	}
	self, err := os.Open("/proc/self/exe")
	if err != nil {
		return err
	}
	defer self.Close()
	if err = p.stage(o, self, tx); err != nil {
		return errors.New("cannot write node files; stopped before activation")
	}
	if _, err = ctl("daemon-reload"); err == nil {
		_, err = ctl("enable", "--now", title+".service")
		if err == nil {
			_, err = ctl("is-active", "--quiet", title+".service")
		}
	}
	if err != nil {
		_, _ = ctl("disable", "--now", title+".service")
		state, e := ctl("show", "--property=ActiveState", "--value", title+".service")
		if e != nil || state != "inactive" && state != "failed" {
			preserve = true
			return errors.New("activation failed; cleanup unconfirmed, preserved files for review")
		}
		tx.rollback()
		preserve = true
		_, _ = ctl("daemon-reload")
		return errors.New("service startup failed; inspected stopped state and attempted rollback")
	}
	preserve = true
	fmt.Printf("Service ready. Client file: %s (mode 0600, root only). Transfer privately, then remove the export after checking your backup.\n", p.export)
	return nil
}
