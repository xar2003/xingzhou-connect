//go:build !linux

package main

import "errors"

func manageServer([]string) error { return errors.New("Linux systemd host required") }
