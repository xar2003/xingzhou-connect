//go:build !linux

package main

import "errors"

func manageTLS([]string) error { return errors.New("Linux systemd host required") }
