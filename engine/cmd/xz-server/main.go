// The portable server has exactly one authenticated VPN peer. No HTTP admin
// port, shell commands in configuration, global route or forwarding changes.
package main

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/xar2003/xingzhou-connect/engine/internal/gateway"
	"github.com/xar2003/xingzhou-connect/engine/internal/tdtls"
)

const (
	title         = "xingzhou-connect"
	unitPath      = "/etc/systemd/system/xingzhou-connect.service"
	serviceBin    = "/usr/local/lib/xingzhou-connect/xz-server"
	serviceConfig = "/etc/xingzhou-connect/service.json"
)

const release = "0.9.8"
var usage = errors.New("usage: xz-server plan|install --mode wg|awg --host IPv4 [--port N --client IP --dns IP --lan-source IP] | status | restart|upgrade|rollback|uninstall|claim|ack --expect STAMP | trial SOURCE_IP --host LAN_IP [options] | gen-tls-config [flags] | serve-tls [flags] | plan-tls|install-tls --host IPv4 [--port N --sni HOST --wan-dev auto|DEV --node-id ID --label LABEL] | status-tls|verify-tls | claim-tls|ack-tls|restart-tls|upgrade-tls|rollback-tls|uninstall-tls|list-tls-members|issue-tls-member|revoke-tls-member|rotate-tls-member-sub|prune-tls-member --expect STAMP | enable-reality-tls --expect STAMP [--sni HOST] | version")

func parse(args []string) (gateway.Options, error) {
	var o gateway.Options
	fs := flag.NewFlagSet(title, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	m := fs.String("mode", "wg", "protocol")
	h := fs.String("host", "", "IPv4")
	p := fs.String("port", "51820", "UDP port")
	dns := fs.String("dns", "1.1.1.1", "DNS")
	client := fs.String("client", "10.99.0.2", "client")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return o, usage
	}
	port, err := strconv.ParseUint(*p, 10, 16)
	if err != nil {
		return o, usage
	}
	o.Mode = *m
	o.Port = uint16(port)
	o.Host, _ = netip.ParseAddr(*h)
	o.DNS, _ = netip.ParseAddr(*dns)
	o.Client, _ = netip.ParseAddr(*client)
	if o.Check() != nil {
		return o, usage
	}
	return o, nil
}
func command(args []string) error {
	if len(args) == 0 {
		return usage
	}
	if len(args) == 1 {
		switch args[0] {
		case "version":
			fmt.Println("XINGZHOU server", release)
			return nil
		case "serve":
			return serve()
		}
	}
	switch args[0] {
	case "gen-tls-config":
		return runGenTLSConfig(args[1:])
	case "serve-tls":
		return runServeTLS(args[1:])
	case "status-tls", "plan-tls", "install-tls", "claim-tls", "ack-tls", "restart-tls", "upgrade-tls", "rollback-tls", "uninstall-tls", "verify-tls", "enable-reality-tls",
		"list-tls-members", "issue-tls-member", "revoke-tls-member", "rotate-tls-member-sub", "prune-tls-member":
		return manageTLS(args)
	}
	if args[0] == "trial" && len(args) >= 3 {
		addr, e := netip.ParseAddr(args[1])
		if e != nil || !addr.Is4() || !addr.IsPrivate() {
			return usage
		}
		o, e := parse(args[2:])
		if e != nil {
			return e
		}
		return trial(o, addr, "trial-"+o.Mode)
	}
	return manageServer(args)
}
func serve() error {
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	if !filepath.IsAbs(dir) {
		return errors.New("systemd credentials required")
	}
	file, e := os.Open(filepath.Join(dir, "profile"))
	if e != nil {
		return errors.New("node credential not found")
	}
	defer file.Close()
	raw, e := io.ReadAll(io.LimitReader(file, 8193))
	if e != nil || len(raw) > 8192 {
		return errors.New("bad credential")
	}
	defer clear(raw)
	var c gateway.Config
	if json.Unmarshal(raw, &c) != nil || c.Check() != nil {
		return errors.New("bad node configuration")
	}
	own := []netip.Addr{c.Host}
	ips, e := net.InterfaceAddrs()
	if e != nil {
		return errors.New("cannot enumerate host addresses")
	}
	for _, a := range ips {
		if v, e := netip.ParsePrefix(a.String()); e == nil {
			own = append(own, v.Addr())
		}
	}
	forward := gateway.PublicForward(own)
	if c.TrialSource.IsValid() {
		forward = gateway.WithTrialCheck(forward)
	}
	dev, e := c.Start(c.Listener(), forward)
	if e != nil {
		return e
	}
	defer dev.Close()
	notify := os.Getenv("NOTIFY_SOCKET")
	if notify == "" {
		return errors.New("missing service manager")
	}
	sock, e := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: notify, Net: "unixgram"})
	if e != nil {
		return errors.New("service manager unavailable")
	}
	_, e = sock.Write([]byte("READY=1"))
	sock.Close()
	if e != nil {
		return errors.New("startup notification failed")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	select {
	case <-ctx.Done():
		return nil
	case <-dev.Wait():
		return errors.New("device stopped")
	}
}

func tuneTLSRuntime() {
	n := runtime.NumCPU()
	if n < 1 {
		n = 1
	}
	if n > 4 {
		n = 4
	}
	// On 1-vCPU hosts, NumCPU()==1 so GOMAXPROCS stays 1 to avoid scheduler thrashing.
	runtime.GOMAXPROCS(n)
	debug.SetMemoryLimit(128 << 20)
}

func runGenTLSConfig(args []string) error {
	fs := flag.NewFlagSet("gen-tls-config", flag.ContinueOnError)
	var p tdtls.GenConfigParams
	fs.StringVar(&p.OutCert, "out-cert", "", "output certificate PEM path")
	fs.StringVar(&p.OutKey, "out-key", "", "output private key PEM path (0600)")
	fs.StringVar(&p.OutPSK, "out-psk", "", "optional output PSK hex file path (0600)")
	fs.StringVar(&p.OutClientJSON, "out-client-json", "", "output client tls-nodes.json path (0600); omit or '-' to print JSON to stdout")
	fs.StringVar(&p.SNI, "sni", "node-01.xingzhou.internal", "TLS SNI hostname")
	fs.StringVar(&p.Server, "server", "", "server public IPv4 or hostname")
	fs.IntVar(&p.Port, "port", 443, "server TCP port")
	fs.StringVar(&p.NodeID, "node-id", "node-01", "node identifier")
	fs.StringVar(&p.Label, "label", "Xingzhou Node 01 (TD-TLS-1)", "node display label")
	fs.StringVar(&p.KeyType, "key-type", "ecdsa-p256", "certificate key type (ecdsa-p256 or ed25519)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if p.OutCert == "" || p.OutKey == "" || p.Server == "" {
		return errors.New("gen-tls-config requires --out-cert, --out-key, and --server")
	}
	res, err := tdtls.GenerateConfig(p)
	if err != nil {
		return err
	}
	if p.OutClientJSON == "" || p.OutClientJSON == "-" {
		_, err = os.Stdout.Write(res.ClientJSON)
		return err
	}
	fmt.Printf("cert_sha256=%s\n", res.CertSHA256)
	return nil
}

func runServeTLS(args []string) error {
	tuneTLSRuntime()
	fs := flag.NewFlagSet("serve-tls", flag.ContinueOnError)
	var (
		listenAddr   string
		certPath     string
		keyPath      string
		pskFile      string
		maxSessions  int
		idleSec      int
		wanDev       string
		ctrlSock     string
		realityPath  string
		allowPrivate bool
	)
	fs.StringVar(&listenAddr, "listen", ":443", "TCP listen address")
	fs.StringVar(&certPath, "cert", "", "TLS certificate PEM path (defaults to $CREDENTIALS_DIRECTORY/cert.pem)")
	fs.StringVar(&keyPath, "key", "", "TLS private key PEM path (defaults to $CREDENTIALS_DIRECTORY/key.pem)")
	fs.StringVar(&pskFile, "psk-file", "", "32-byte PSK hex file path (defaults to $CREDENTIALS_DIRECTORY/psk.hex)")
	fs.IntVar(&maxSessions, "max-sessions", tdtls.DefaultMaxSessions, "maximum concurrent TLS sessions")
	fs.IntVar(&idleSec, "idle-timeout-sec", 180, "session idle timeout in seconds")
	fs.StringVar(&wanDev, "wan-dev", "enp1s0", "WAN interface name for fq telemetry")
	fs.StringVar(&ctrlSock, "ctrl-sock", "", "optional root-only Unix control socket path for live member reload and stats")
	fs.StringVar(&realityPath, "reality-config", "", "optional REALITY reality.json path (defaults to $CREDENTIALS_DIRECTORY/reality.json when present)")
	fs.BoolVar(&allowPrivate, "allow-private", false, "allow private/loopback targets (for local loopback tests only)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if dir := os.Getenv("CREDENTIALS_DIRECTORY"); filepath.IsAbs(dir) {
		if certPath == "" {
			certPath = filepath.Join(dir, "cert.pem")
		}
		if keyPath == "" {
			keyPath = filepath.Join(dir, "key.pem")
		}
		if pskFile == "" {
			pskFile = filepath.Join(dir, "psk.hex")
		}
		if realityPath == "" {
			if candidate := filepath.Join(dir, "reality.json"); fileExists(candidate) {
				realityPath = candidate
			}
		}
	}
	var (
		realityCfg  tdtls.RealityConfigFile
		realityPriv []byte
	)
	if realityPath != "" {
		raw, err := os.ReadFile(realityPath)
		if err != nil {
			return fmt.Errorf("read reality config: %w", err)
		}
		realityCfg, realityPriv, err = tdtls.ParseRealityConfigFile(raw)
		clear(raw)
		if err != nil {
			return err
		}
		defer clear(realityPriv)
	}
	if pskFile == "" || (realityPath == "" && (certPath == "" || keyPath == "")) {
		return errors.New("--cert, --key, and --psk-file (or systemd CREDENTIALS_DIRECTORY) are required")
	}

	var cert tls.Certificate
	if realityPath == "" {
		loaded, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return fmt.Errorf("load cert/key: %w", err)
		}
		cert = loaded
	}
	rawPSK, err := os.ReadFile(pskFile)
	if err != nil {
		return fmt.Errorf("read psk file: %w", err)
	}
	defer clear(rawPSK)
	pskHex := strings.TrimSpace(string(rawPSK))
	psk, err := hex.DecodeString(pskHex)
	if err != nil || len(psk) != 32 {
		return errors.New("invalid PSK (expected 64 hex characters)")
	}
	defer clear(psk)

	members, err := loadStartupMembers()
	if err != nil {
		return err
	}
	idle := time.Duration(idleSec) * time.Second
	if idle <= 0 {
		idle = tdtls.DefaultIdleTimeout
	}
	var listenPort uint16
	if _, portStr, err := net.SplitHostPort(listenAddr); err == nil {
		if p, perr := strconv.ParseUint(portStr, 10, 16); perr == nil {
			listenPort = uint16(p)
		}
	}
	srv, err := tdtls.NewServer(tdtls.ServerConfig{
		Cert:          cert,
		PSK:           psk,
		Members:       members,
		MaxSessions:   maxSessions,
		IdleTimeout:   idle,
		WanDev:        wanDev,
		AllowPrivate:  allowPrivate,
		ServerPort:    listenPort,
		ServerVersion: release,
		RealityPrivateKey:  realityPriv,
		RealityPublicKey:   realityCfg.PublicKey,
		RealityShortID:     realityCfg.ShortID,
		RealityDest:        realityCfg.Dest,
		RealityServerNames: realityCfg.ServerNames,
	})
	clearKeyEntries(members)
	if err != nil {
		return err
	}

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", listenAddr, err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	stopCtrl, err := startTLSCtrlSock(ctx, ctrlSock, srv)
	if err != nil {
		_ = ln.Close()
		return err
	}
	defer stopCtrl()
	if notify := os.Getenv("NOTIFY_SOCKET"); notify != "" {
		sock, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: notify, Net: "unixgram"})
		if err != nil {
			_ = ln.Close()
			return errors.New("service manager unavailable")
		}
		_, werr := sock.Write([]byte("READY=1"))
		_ = sock.Close()
		if werr != nil {
			_ = ln.Close()
			return errors.New("startup notification failed")
		}
	}
	fmt.Fprintf(os.Stderr, "%s %s listening on %s (GOMAXPROCS=%d, max_sessions=%d)\n",
		tdtls.ProtocolVersion, tdtls.ServerRev, ln.Addr().String(), runtime.GOMAXPROCS(0), maxSessions)
	return srv.Serve(ctx, ln)
}
func fileExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.Mode().IsRegular()
}

func main() {
	debug.SetTraceback("none")
	if e := command(os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, "XZ_SERVER:", e)
		os.Exit(1)
	}
}
