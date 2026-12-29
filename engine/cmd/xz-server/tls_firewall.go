package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	defaultTLSSysctlConfPath = "/etc/sysctl.d/99-xingzhou-tls.conf"
	tlsSysctlContent         = "net.core.default_qdisc = fq\n" +
		"net.ipv4.tcp_congestion_control = bbr\n" +
		"net.core.rmem_max = 4194304\n" +
		"net.core.wmem_max = 4194304\n" +
		"net.ipv4.tcp_rmem = 4096 87380 4194304\n" +
		"net.ipv4.tcp_wmem = 4096 65536 4194304\n"
)

var (
	lookFirewallPath  = exec.LookPath
	runFirewallCmd    = defaultRunSystemCmd
	tlsSysctlConfPath = defaultTLSSysctlConfPath
	runSysctlCmd      = defaultRunSystemCmd
)

func defaultRunSystemCmd(bin string, args ...string) (string, error) {
	resolved := bin
	if runtime.GOOS != "windows" && !strings.ContainsRune(bin, filepath.Separator) {
		if p, err := exec.LookPath(bin); err == nil {
			resolved = p
		} else {
			for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/bin", "/bin"} {
				cand := filepath.Join(dir, bin)
				if st, serr := os.Stat(cand); serr == nil && !st.IsDir() {
					resolved = cand
					break
				}
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, resolved, args...)
	if runtime.GOOS != "windows" {
		c.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"}
		c.Dir = "/"
	}
	b, err := c.Output()
	return string(b), err
}

// ensureTLSFirewall opens the chosen AnyTLS TCP port on an active ufw or
// firewalld host firewall. It never modifies SSH rules, never enables an
// inactive firewall, and is strictly best-effort so installTLS never fails.
func ensureTLSFirewall(port uint16) string {
	if port == 0 || port == 22 {
		return "none"
	}
	if ufwPath, err := lookFirewallPath("ufw"); err == nil && ufwPath != "" {
		out, err := runFirewallCmd(ufwPath, "status")
		if err != nil {
			return "ufw-error"
		}
		if !strings.Contains(out, "Status: active") {
			return "ufw-inactive"
		}
		if _, err := runFirewallCmd(ufwPath, "allow", fmt.Sprintf("%d/tcp", port), "comment", "xingzhou-tls"); err != nil {
			return "ufw-error"
		}
		return "ufw"
	}
	if fwPath, err := lookFirewallPath("firewall-cmd"); err == nil && fwPath != "" {
		out, err := runFirewallCmd(fwPath, "--state")
		if err != nil || strings.TrimSpace(out) != "running" {
			return "none"
		}
		portArg := fmt.Sprintf("--add-port=%d/tcp", port)
		if _, err := runFirewallCmd(fwPath, portArg); err != nil {
			return "firewalld-error"
		}
		if _, err := runFirewallCmd(fwPath, "--permanent", portArg); err != nil {
			return "firewalld-error"
		}
		return "firewalld"
	}
	return "none"
}

// ensureTLSNetworkTuning writes best-effort BBR + FQ + 4 MiB socket buffer
// sysctl tuning and invokes sysctl -p. Callers ignore returned errors so
// restricted kernels or containers never fail installation.
func ensureTLSNetworkTuning() error {
	path := tlsSysctlConfPath
	if path == "" {
		return errors.New("empty sysctl config path")
	}
	if st, err := os.Lstat(path); err == nil {
		if !st.Mode().IsRegular() {
			return errors.New("sysctl config path is not a regular file")
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	dir := filepath.Dir(path)
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		if err != nil {
			return err
		}
		return errors.New("sysctl config directory missing")
	}
	tmp := filepath.Join(dir, ".next-99-xingzhou-tls-"+newID())
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0644)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if _, err = f.WriteString(tlsSysctlContent); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Chmod(tmp, 0644); err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	cleanup = false
	_, err = runSysctlCmd("sysctl", "-p", path)
	return err
}

// removeTLSNetworkTuning best-effort removes the managed sysctl drop-in file
// if present as a regular file.
func removeTLSNetworkTuning() error {
	path := tlsSysctlConfPath
	if path == "" {
		return nil
	}
	st, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	if !st.Mode().IsRegular() {
		return errors.New("sysctl config path is not a regular file")
	}
	return os.Remove(path)
}
