package main

import (
	"bytes"
	"context"
	"testing"
)

func TestHealthAssessesIndependentDestinations(t *testing.T) {
	for _, c := range []struct {
		one, two, want string
		calls          int
	}{
		{"VERIFIED", "DNS_FAILED", "VERIFIED", 1},
		{"TLS_FAILED", "VERIFIED", "VERIFIED", 2},
		{"DNS_FAILED", "VERIFIED", "VERIFIED", 2},
		{"DNS_FAILED", "DNS_FAILED", "DNS_FAILED", 2},
		{"TLS_FAILED", "DNS_FAILED", "TLS_FAILED", 2},
	} {
		peers := map[string]bool{}
		run := func(_ context.Context, s string) string {
			if peers[s] {
				t.Fatal("retry on same host")
			}
			peers[s] = true
			if len(peers) == 1 {
				return c.one
			}
			return c.two
		}
		if actual := assess(context.Background(), run, nil); actual != c.want || len(peers) != c.calls {
			t.Fatalf("result=%s", actual)
		}
		peers = map[string]bool{}
		var buf bytes.Buffer
		if actual := assess(context.Background(), run, &buf); actual != c.want || len(peers) != 2 {
			t.Fatal("qualification")
		}
	}
}
