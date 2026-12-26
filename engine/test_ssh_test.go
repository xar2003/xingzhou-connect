//go:build xz_tcp && !xz_tls

package main

import (
	"context"
	M "github.com/sagernet/sing/common/metadata"
	"testing"
	"time"
)

func TestSSHProfile(t *testing.T) {
	port, host, key := loopSSH(t)
	p := profile{Mode: flavor, Host: "127.0.0.1", Port: port, User: "fixture", HostKey: host, SSHKey: key, Default: "proxy"}
	verifyOffline(t, p)
	verifyEcho(t, p, false)
	_, other, _ := loopSSH(t)
	p.HostKey = other
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()
	b, e := create(ctx, p, false)
	labOK(t, e)
	defer b.Close()
	labOK(t, b.Start())
	path, _ := b.Outbound().Outbound("proxy")
	if c, e := path.DialContext(ctx, "tcp", M.ParseSocksaddr("10.99.0.1:7443")); e == nil {
		c.Close()
		t.Fatal("server with wrong host key accepted")
	}
}
