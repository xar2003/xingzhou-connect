//go:build !linux

package main

import (
	"context"
	"errors"

	"github.com/xar2003/xingzhou-connect/engine/internal/tdtls"
)

func loadStartupMembers() ([]tdtls.KeyEntry, error) { return nil, nil }

func startTLSCtrlSock(_ context.Context, sockPath string, _ *tdtls.Server) (func(), error) {
	if sockPath != "" {
		return nil, errors.New("Linux systemd host required for --ctrl-sock")
	}
	return func() {}, nil
}
