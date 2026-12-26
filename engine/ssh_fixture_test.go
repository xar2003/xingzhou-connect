//go:build xz_tcp && !xz_tls

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"golang.org/x/crypto/ssh"
	"io"
	"net"
	"strings"
	"testing"
)

func loopSSH(t *testing.T) (int, string, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	labOK(t, err)
	authKey, err := ssh.NewPublicKey(pub)
	labOK(t, err)
	block, err := ssh.MarshalPrivateKey(priv, "ephemeral fixture")
	labOK(t, err)
	_, host, err := ed25519.GenerateKey(rand.Reader)
	labOK(t, err)
	signer, err := ssh.NewSignerFromKey(host)
	labOK(t, err)
	conf := &ssh.ServerConfig{PublicKeyCallback: func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if c.User() == "fixture" && bytes.Equal(k.Marshal(), authKey.Marshal()) {
			return nil, nil
		}
		return nil, invalid
	}}
	conf.AddHostKey(signer)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	labOK(t, err)
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			client, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer client.Close()
				srv, chans, requests, err := ssh.NewServerConn(client, conf)
				if err != nil {
					return
				}
				defer srv.Close()
				go ssh.DiscardRequests(requests)
				for ch := range chans {
					if ch.ChannelType() != "direct-tcpip" {
						ch.Reject(ssh.UnknownChannelType, "lab")
						continue
					}
					stream, reqs, err := ch.Accept()
					if err != nil {
						continue
					}
					go ssh.DiscardRequests(reqs)
					go func() { defer stream.Close(); io.Copy(stream, stream) }()
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))), string(pem.EncodeToMemory(block))
}
