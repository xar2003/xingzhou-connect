//go:build windows && (xz_isolated || xz_portable)

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/sys/windows"
	"io"
	"net"
	"os"
	"runtime/debug"
	"time"
)

// These images can run only the lab protocol. They are never distributed as
// selectable engines. No input can change the adapter name or the TUN scope.
func main() {
	debug.SetTraceback("none")
	if len(os.Args) != 2 {
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version":
		fmt.Println("XZ-LAB", labName, flavor)
	case "sample":
		if windows.GetCurrentProcessToken().IsElevated() {
			os.Exit(3)
		}
		if err := sample(); err != nil {
			os.Exit(5)
		}
	case "run", "dry":
		isRun := os.Args[1] == "run"
		if isRun != windows.GetCurrentProcessToken().IsElevated() {
			os.Exit(3)
		}
		watchdog := time.AfterFunc(78*time.Second, func() { os.Exit(9) })
		defer watchdog.Stop()
		if err := runLab(isRun, os.Stdin, os.Stdout); err != nil {
			// Never forward a configuration, credentials or raw library error.
			fmt.Fprintln(os.Stderr, "LAB FAILED")
			os.Exit(1)
		}
	default:
		os.Exit(2)
	}
}

func runLab(real bool, r io.Reader, w io.Writer) error {
	br := bufio.NewReaderSize(r, maxConfig+1)
	b, e := br.ReadSlice('\n')
	if e != nil || len(b) > maxConfig {
		return invalid
	}
	p, e := readProfile(b)
	clear(b)
	if e != nil || p.verifyUplink() != nil || p.Default != "proxy" || p.Mode == "tcp" || p.Mode == "tls" {
		return invalid
	}
	ctx, cancel := context.WithTimeout(context.Background(), 65*time.Second)
	defer cancel()
	plan, e := labSetup(p, real)
	if e != nil {
		return e
	}
	defer plan.close()
	core, e := createConfigured(ctx, plan.p, plan.config)
	if e != nil {
		return e
	}
	defer core.Close()
	if !real && !plan.offlinePeer {
		fmt.Fprintln(w, "DRY", labName, flavor)
		return nil
	}
	if e = core.Start(); e != nil {
		return e
	}
	test := func(ctx context.Context) probeResult {
		if plan.offlinePeer {
			started := time.Now()
			if trialExchange(ctx, core, io.Discard) != nil || offlineFixtures(ctx, core) != nil {
				return probeResult{state: "TLS_FAILED", ms: elapsedMS(started)}
			}
			return probeResult{state: "VERIFIED", ms: elapsedMS(started)}
		}
		return probe(ctx, core, nil)
	}
	if !real {
		if test(ctx).state != "VERIFIED" {
			return invalid
		}
		fmt.Fprintln(w, "DRY", labName, flavor)
		return nil
	}
	return controlLoop(ctx, cancel, br, w, core.Box, test)
}

// Exercise the offline resolver and HTTP service through the encrypted
// peer before any TUN-level assertion. Only used by the portable build.
func offlineFixtures(ctx context.Context, core *engineBox) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if core.dnsRouter == nil || core.privateDNS == nil {
		return invalid
	}
	addresses, err := core.dnsRouter.Lookup(ctx, "probe.xz.test", adapter.DNSQueryOptions{
		Transport:    core.privateDNS,
		Strategy:     C.DomainStrategyIPv4Only,
		DisableCache: true,
	})
	if err != nil || len(addresses) != 1 || addresses[0].String() != "192.0.2.254" {
		return invalid
	}
	out, ok := core.Outbound().Outbound("proxy")
	if !ok {
		return invalid
	}
	conn, err := out.DialContext(ctx, "tcp", M.ParseSocksaddr("192.0.2.253:8080"))
	if err != nil {
		return err
	}
	defer conn.Close()
	until, _ := ctx.Deadline()
	_ = conn.SetDeadline(until)
	var key [16]byte
	if _, err = rand.Read(key[:]); err != nil {
		return err
	}
	if _, err = fmt.Fprintf(conn, "GET /%x HTTP/1.1\r\nHost: allow.xz.test\r\nConnection: close\r\n\r\n", key); err != nil {
		return err
	}
	want := []byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: 32\r\nConnection: close\r\n\r\n%x", key))
	got := make([]byte, len(want))
	if _, err = io.ReadFull(conn, got); err != nil || !bytes.Equal(got, want) {
		return invalid
	}
	return nil
}

type labPlan struct {
	p           profile
	config      obj
	close       func()
	offlinePeer bool
}

// A second process, selected by image name. It cannot be instructed to
// connect anywhere except the private fixture within the lab adapter.
func sample() error {
	nic, err := net.InterfaceByName(labIf)
	if err != nil || nic.Flags&net.FlagUp == 0 {
		return invalid
	}
	addresses, e := nic.Addrs()
	if e != nil {
		return e
	}
	found := false
	for _, a := range addresses {
		ip, _, e := net.ParseCIDR(a.String())
		if e == nil && ip.String() == labAddress {
			found = true
		}
	}
	if !found {
		return invalid
	}
	d := net.Dialer{Timeout: 2500 * time.Millisecond, LocalAddr: &net.TCPAddr{IP: net.ParseIP(labAddress)}}
	c, e := d.Dial("tcp4", "192.0.2.254:49793")
	if e != nil {
		if errors.Is(e, windows.WSAECONNREFUSED) || errors.Is(e, windows.WSAECONNRESET) || errors.Is(e, windows.WSAECONNABORTED) || errors.Is(e, windows.WSAETIMEDOUT) || os.IsTimeout(e) {
			fmt.Println("BLOCKED")
			return nil
		}
		return e
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2500 * time.Millisecond))
	m := [32]byte{'X', 'Z', 'Q', '1'}
	_, e = c.Write(m[:])
	if e == nil {
		_, e = io.ReadFull(c, m[:])
	}
	if e == nil {
		return invalid
	}
	if errors.Is(e, io.EOF) || errors.Is(e, windows.WSAECONNRESET) || errors.Is(e, windows.WSAECONNABORTED) || os.IsTimeout(e) {
		fmt.Println("BLOCKED")
		return nil
	}
	return e
}
