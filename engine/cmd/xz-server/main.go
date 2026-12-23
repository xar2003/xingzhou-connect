// The portable server has exactly one authenticated VPN peer. No HTTP admin
// port, shell commands in configuration, global route or forwarding changes.
package main

import (
	"context"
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
	"runtime/debug"
	"strconv"
	"syscall"

	"github.com/xar2003/xingzhou-connect/engine/internal/gateway"
)

const (
	title         = "xingzhou-connect"
	unitPath      = "/etc/systemd/system/xingzhou-connect.service"
	serviceBin    = "/usr/local/lib/xingzhou-connect/xz-server"
	serviceConfig = "/etc/xingzhou-connect/service.json"
)

var usage = errors.New("usage: xz-server plan|install --mode wg|awg --host IPv4 [--port 51820 --client 10.99.0.2 --dns 1.1.1.1]  |  trial SOURCE_IP --host LAN_IP [options]  |  version")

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
			fmt.Println("XINGZHOU server 0.1.0-preview.2")
			return nil
		case "serve":
			return serve()
		}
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
	if args[0] != "install" && args[0] != "plan" {
		return usage
	}
	o, e := parse(args[1:])
	if e != nil {
		return e
	}
	fmt.Printf("Protocol %s  ·  Endpoint %s:%d/udp  ·  Peer %s/32\n", o.Mode, o.Host, o.Port, o.Client)
	fmt.Println("No changes to firewall, SSH, NAT, or kernel forwarding. Permit the selected UDP port in your provider firewall.")
	if e = preflight(o); e != nil {
		return e
	}
	if args[0] == "plan" {
		fmt.Println("Preflight passed. No files written.")
		return nil
	}
	return install(o)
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
func main() {
	debug.SetTraceback("none")
	if e := command(os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
