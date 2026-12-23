//go:build !linux

package main

import (
	"errors"
	"github.com/xar2003/xingzhou-connect/engine/internal/gateway"
)

func preflight(_ gateway.Options) error { return errors.New("Linux systemd host required") }
func install(o gateway.Options) error   { return preflight(o) }
