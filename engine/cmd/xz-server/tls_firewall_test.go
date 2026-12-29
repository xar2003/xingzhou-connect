package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

type recordedCmd struct {
	bin  string
	args []string
}

func withMockFirewallHooks(
	t *testing.T,
	look func(string) (string, error),
	run func(string, ...string) (string, error),
) {
	t.Helper()
	origLook := lookFirewallPath
	origRun := runFirewallCmd
	lookFirewallPath = look
	runFirewallCmd = run
	t.Cleanup(func() {
		lookFirewallPath = origLook
		runFirewallCmd = origRun
	})
}

func withMockSysctlHooks(
	t *testing.T,
	confPath string,
	run func(string, ...string) (string, error),
) {
	t.Helper()
	origPath := tlsSysctlConfPath
	origRun := runSysctlCmd
	tlsSysctlConfPath = confPath
	runSysctlCmd = run
	t.Cleanup(func() {
		tlsSysctlConfPath = origPath
		runSysctlCmd = origRun
	})
}

func TestEnsureTLSFirewallUFWActive(t *testing.T) {
	var calls []recordedCmd
	withMockFirewallHooks(
		t,
		func(name string) (string, error) {
			if name == "ufw" {
				return "/usr/sbin/ufw", nil
			}
			return "", errors.New("not found")
		},
		func(bin string, args ...string) (string, error) {
			calls = append(calls, recordedCmd{bin: bin, args: append([]string(nil), args...)})
			if len(args) == 1 && args[0] == "status" {
				return "Status: active\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW       Anywhere\n", nil
			}
			return "Rule added\n", nil
		},
	)

	got := ensureTLSFirewall(443)
	if got != "ufw" {
		t.Fatalf("ensureTLSFirewall(443) = %q, want %q", got, "ufw")
	}
	wantCalls := []recordedCmd{
		{bin: "/usr/sbin/ufw", args: []string{"status"}},
		{bin: "/usr/sbin/ufw", args: []string{"allow", "443/tcp", "comment", "xingzhou-tls"}},
	}
	if !reflect.DeepEqual(calls, wantCalls) {
		t.Fatalf("ufw calls = %#v, want %#v", calls, wantCalls)
	}
}

func TestEnsureTLSFirewallUFWInactive(t *testing.T) {
	var calls []recordedCmd
	withMockFirewallHooks(
		t,
		func(name string) (string, error) {
			if name == "ufw" {
				return "/usr/sbin/ufw", nil
			}
			return "", errors.New("not found")
		},
		func(bin string, args ...string) (string, error) {
			calls = append(calls, recordedCmd{bin: bin, args: append([]string(nil), args...)})
			return "Status: inactive\n", nil
		},
	)

	got := ensureTLSFirewall(8443)
	if got != "ufw-inactive" {
		t.Fatalf("ensureTLSFirewall(8443) = %q, want %q", got, "ufw-inactive")
	}
	if len(calls) != 1 || calls[0].bin != "/usr/sbin/ufw" || !reflect.DeepEqual(calls[0].args, []string{"status"}) {
		t.Fatalf("inactive ufw must only inspect status and never allow/enable: %#v", calls)
	}
}

func TestEnsureTLSFirewallUFWErrors(t *testing.T) {
	t.Run("status error", func(t *testing.T) {
		var calls []recordedCmd
		withMockFirewallHooks(
			t,
			func(name string) (string, error) {
				if name == "ufw" {
					return "/usr/sbin/ufw", nil
				}
				return "", errors.New("not found")
			},
			func(bin string, args ...string) (string, error) {
				calls = append(calls, recordedCmd{bin: bin, args: append([]string(nil), args...)})
				return "", errors.New("permission denied")
			},
		)
		if got := ensureTLSFirewall(443); got != "ufw-error" {
			t.Fatalf("got %q want ufw-error", got)
		}
		if len(calls) != 1 {
			t.Fatalf("expected 1 call, got %d", len(calls))
		}
	})

	t.Run("allow error", func(t *testing.T) {
		withMockFirewallHooks(
			t,
			func(name string) (string, error) {
				if name == "ufw" {
					return "/usr/sbin/ufw", nil
				}
				return "", errors.New("not found")
			},
			func(bin string, args ...string) (string, error) {
				if len(args) == 1 && args[0] == "status" {
					return "Status: active\n", nil
				}
				return "", errors.New("iptables failed")
			},
		)
		if got := ensureTLSFirewall(443); got != "ufw-error" {
			t.Fatalf("got %q want ufw-error", got)
		}
	})
}

func TestEnsureTLSFirewallFirewalldRunning(t *testing.T) {
	var calls []recordedCmd
	withMockFirewallHooks(
		t,
		func(name string) (string, error) {
			if name == "firewall-cmd" {
				return "/usr/bin/firewall-cmd", nil
			}
			return "", errors.New("not found")
		},
		func(bin string, args ...string) (string, error) {
			calls = append(calls, recordedCmd{bin: bin, args: append([]string(nil), args...)})
			if len(args) == 1 && args[0] == "--state" {
				return "running\n", nil
			}
			return "success\n", nil
		},
	)

	got := ensureTLSFirewall(8443)
	if got != "firewalld" {
		t.Fatalf("ensureTLSFirewall(8443) = %q, want %q", got, "firewalld")
	}
	wantCalls := []recordedCmd{
		{bin: "/usr/bin/firewall-cmd", args: []string{"--state"}},
		{bin: "/usr/bin/firewall-cmd", args: []string{"--add-port=8443/tcp"}},
		{bin: "/usr/bin/firewall-cmd", args: []string{"--permanent", "--add-port=8443/tcp"}},
	}
	if !reflect.DeepEqual(calls, wantCalls) {
		t.Fatalf("firewall-cmd calls = %#v, want %#v", calls, wantCalls)
	}
}

func TestEnsureTLSFirewallFirewalldStopped(t *testing.T) {
	for _, tc := range []struct {
		name string
		out  string
		err  error
	}{
		{name: "not running zero exit", out: "not running\n", err: nil},
		{name: "not running exit 252", out: "", err: errors.New("exit status 252")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []recordedCmd
			withMockFirewallHooks(
				t,
				func(name string) (string, error) {
					if name == "firewall-cmd" {
						return "/usr/bin/firewall-cmd", nil
					}
					return "", errors.New("not found")
				},
				func(bin string, args ...string) (string, error) {
					calls = append(calls, recordedCmd{bin: bin, args: append([]string(nil), args...)})
					return tc.out, tc.err
				},
			)
			if got := ensureTLSFirewall(443); got != "none" {
				t.Fatalf("got %q want none", got)
			}
			if len(calls) != 1 || !reflect.DeepEqual(calls[0].args, []string{"--state"}) {
				t.Fatalf("stopped firewalld must not invoke add-port: %#v", calls)
			}
		})
	}
}

func TestEnsureTLSFirewallFirewalldErrors(t *testing.T) {
	t.Run("runtime add-port fails", func(t *testing.T) {
		var calls []recordedCmd
		withMockFirewallHooks(
			t,
			func(name string) (string, error) {
				if name == "firewall-cmd" {
					return "/usr/bin/firewall-cmd", nil
				}
				return "", errors.New("not found")
			},
			func(bin string, args ...string) (string, error) {
				calls = append(calls, recordedCmd{bin: bin, args: append([]string(nil), args...)})
				if len(args) == 1 && args[0] == "--state" {
					return "running\n", nil
				}
				return "", errors.New("INVALID_ZONE")
			},
		)
		if got := ensureTLSFirewall(443); got != "firewalld-error" {
			t.Fatalf("got %q want firewalld-error", got)
		}
		if len(calls) != 2 {
			t.Fatalf("expected 2 calls, got %d: %#v", len(calls), calls)
		}
	})

	t.Run("permanent add-port fails", func(t *testing.T) {
		var calls []recordedCmd
		withMockFirewallHooks(
			t,
			func(name string) (string, error) {
				if name == "firewall-cmd" {
					return "/usr/bin/firewall-cmd", nil
				}
				return "", errors.New("not found")
			},
			func(bin string, args ...string) (string, error) {
				calls = append(calls, recordedCmd{bin: bin, args: append([]string(nil), args...)})
				if len(args) == 1 && args[0] == "--state" {
					return "running\n", nil
				}
				if len(args) >= 1 && args[0] == "--permanent" {
					return "", errors.New("read-only etc")
				}
				return "success\n", nil
			},
		)
		if got := ensureTLSFirewall(443); got != "firewalld-error" {
			t.Fatalf("got %q want firewalld-error", got)
		}
		if len(calls) != 3 {
			t.Fatalf("expected 3 calls, got %d: %#v", len(calls), calls)
		}
	})
}

func TestEnsureTLSFirewallNoneAndProtectedPorts(t *testing.T) {
	t.Run("neither installed", func(t *testing.T) {
		called := false
		withMockFirewallHooks(
			t,
			func(string) (string, error) { return "", errors.New("not found") },
			func(string, ...string) (string, error) {
				called = true
				return "", nil
			},
		)
		if got := ensureTLSFirewall(443); got != "none" {
			t.Fatalf("got %q want none", got)
		}
		if called {
			t.Fatal("command runner should not be called when neither firewall is installed")
		}
	})

	t.Run("never touches port 0 or SSH port 22", func(t *testing.T) {
		called := false
		withMockFirewallHooks(
			t,
			func(string) (string, error) {
				called = true
				return "/usr/sbin/ufw", nil
			},
			func(string, ...string) (string, error) {
				called = true
				return "Status: active\n", nil
			},
		)
		for _, p := range []uint16{0, 22} {
			if got := ensureTLSFirewall(p); got != "none" {
				t.Fatalf("ensureTLSFirewall(%d) = %q, want none", p, got)
			}
		}
		if called {
			t.Fatal("protected port must never invoke firewall lookup or command")
		}
	})
}

func TestEnsureAndRemoveTLSNetworkTuning(t *testing.T) {
	dir := t.TempDir()
	confPath := filepath.Join(dir, "99-xingzhou-tls.conf")
	var calls []recordedCmd

	withMockSysctlHooks(t, confPath, func(bin string, args ...string) (string, error) {
		calls = append(calls, recordedCmd{bin: bin, args: append([]string(nil), args...)})
		return "", nil
	})

	if err := ensureTLSNetworkTuning(); err != nil {
		t.Fatalf("ensureTLSNetworkTuning failed: %v", err)
	}
	raw, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("read written sysctl conf: %v", err)
	}
	const wantContent = "net.core.default_qdisc = fq\n" +
		"net.ipv4.tcp_congestion_control = bbr\n" +
		"net.core.rmem_max = 4194304\n" +
		"net.core.wmem_max = 4194304\n" +
		"net.ipv4.tcp_rmem = 4096 87380 4194304\n" +
		"net.ipv4.tcp_wmem = 4096 65536 4194304\n"
	if string(raw) != wantContent {
		t.Fatalf("sysctl content mismatch:\ngot:\n%s\nwant:\n%s", string(raw), wantContent)
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(confPath)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0644 {
			t.Fatalf("sysctl conf mode = %o, want 0644", st.Mode().Perm())
		}
	}
	wantCalls := []recordedCmd{{bin: "sysctl", args: []string{"-p", confPath}}}
	if !reflect.DeepEqual(calls, wantCalls) {
		t.Fatalf("sysctl calls = %#v, want %#v", calls, wantCalls)
	}

	// Overwriting an existing regular config file succeeds cleanly.
	if err := os.WriteFile(confPath, []byte("# stale\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := ensureTLSNetworkTuning(); err != nil {
		t.Fatalf("overwrite ensureTLSNetworkTuning failed: %v", err)
	}
	raw2, err := os.ReadFile(confPath)
	if err != nil || string(raw2) != wantContent {
		t.Fatalf("overwritten content mismatch: err=%v content=%q", err, string(raw2))
	}

	// No stray temp files remain in the directory.
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "99-xingzhou-tls.conf" {
		t.Fatalf("unexpected files in sysctl dir: %v err=%v", entries, err)
	}

	// Cleanup removes the drop-in cleanly and is idempotent when already absent.
	if err := removeTLSNetworkTuning(); err != nil {
		t.Fatalf("removeTLSNetworkTuning failed: %v", err)
	}
	if _, err := os.Stat(confPath); !os.IsNotExist(err) {
		t.Fatalf("expected sysctl conf removed, stat err=%v", err)
	}
	if err := removeTLSNetworkTuning(); err != nil {
		t.Fatalf("idempotent removeTLSNetworkTuning failed: %v", err)
	}
}

func TestEnsureTLSNetworkTuningBestEffortErrors(t *testing.T) {
	t.Run("sysctl command fails after writing file", func(t *testing.T) {
		confPath := filepath.Join(t.TempDir(), "99-xingzhou-tls.conf")
		withMockSysctlHooks(t, confPath, func(bin string, args ...string) (string, error) {
			return "", errors.New("sysctl: setting key failed: Read-only file system")
		})
		if err := ensureTLSNetworkTuning(); err == nil {
			t.Fatal("expected error when sysctl fails")
		}
		// File was still written atomically.
		raw, err := os.ReadFile(confPath)
		if err != nil || !strings.Contains(string(raw), "net.ipv4.tcp_congestion_control = bbr") {
			t.Fatalf("expected sysctl file written even if sysctl -p failed: err=%v", err)
		}
	})

	t.Run("missing parent directory does not invoke sysctl", func(t *testing.T) {
		confPath := filepath.Join(t.TempDir(), "missing-dir", "99-xingzhou-tls.conf")
		called := false
		withMockSysctlHooks(t, confPath, func(bin string, args ...string) (string, error) {
			called = true
			return "", nil
		})
		if err := ensureTLSNetworkTuning(); err == nil {
			t.Fatal("expected error for missing directory")
		}
		if called {
			t.Fatal("sysctl must not be invoked when config write fails")
		}
	})

	t.Run("non-regular target directory rejected", func(t *testing.T) {
		targetDir := filepath.Join(t.TempDir(), "99-xingzhou-tls.conf")
		if err := os.Mkdir(targetDir, 0755); err != nil {
			t.Fatal(err)
		}
		called := false
		withMockSysctlHooks(t, targetDir, func(bin string, args ...string) (string, error) {
			called = true
			return "", nil
		})
		if err := ensureTLSNetworkTuning(); err == nil {
			t.Fatal("expected error when target is a directory")
		}
		if called {
			t.Fatal("sysctl must not be invoked for non-regular target")
		}
		if err := removeTLSNetworkTuning(); err == nil {
			t.Fatal("removeTLSNetworkTuning must refuse to remove non-regular path")
		}
	})
}

func TestPlannedTLSReportJSONWireCompat090(t *testing.T) {
	planned := tlsReport{
		State:                 "planned",
		Mode:                  "tls",
		Host:                  "198.51.100.15",
		Port:                  443,
		SNI:                   "node-01.xingzhou.internal",
		WanDev:                "enp1s0",
		Version:               release,
		BbrEnabled:            true,
		SupportsMembers:       true,
		SupportsSubscriptions: true,
		MaxMembers:            tlsMaxMembers,
	}
	raw, err := json.Marshal(planned)
	if err != nil {
		t.Fatalf("marshal planned tlsReport: %v", err)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("unmarshal planned tlsReport: %v", err)
	}
	// Exact planned field set expected by ServerState.Validate record equality in 0.8.0 & 0.9.0 clients.
	wantKeys := map[string]bool{
		"State":                 true,
		"Mode":                  true,
		"Host":                  true,
		"Port":                  true,
		"SNI":                   true,
		"WanDev":                true,
		"Version":               true,
		"BbrEnabled":            true,
		"SupportsMembers":       true,
		"SupportsSubscriptions": true,
		"MaxMembers":            true,
	}
	if len(obj) != len(wantKeys) {
		t.Fatalf("planned tlsReport fields = %v, want exact keys %v", obj, wantKeys)
	}
	for k := range obj {
		if !wantKeys[k] {
			t.Fatalf("unexpected planned tlsReport field %q (breaks ServerState equality)", k)
		}
	}
	if obj["Version"] != "0.9.0" {
		t.Fatalf("planned Version = %v, want 0.9.0", obj["Version"])
	}
}
