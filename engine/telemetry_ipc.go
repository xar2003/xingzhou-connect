package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	telemetrySchema          = "xingzhou-telemetry/v1"
	telemetryEnvVar          = "XINGZHOU_TELEM_PIPE"
	telemetryMinInterval     = 400 * time.Millisecond
	telemetryMaxPayloadBytes = 60 * 1024 // strictly <= 60 KiB
)

var telemetryPipeRE = regexp.MustCompile("^XingzhouConnect-Telem-[a-zA-Z0-9_-]{8,48}$")

type tlsTelemetrySource interface {
	telemetrySnapshot() TelemetryTLS
}

type TelemetryTLS struct {
	Configured    bool    `json:"configured"`
	Ready         bool    `json:"ready"`
	ServerRev     string  `json:"server_rev"`
	Port          int     `json:"port"`
	ActiveStreams int64   `json:"active_streams"`
	IdleSessions  int     `json:"idle_sessions"`
	PoolHits      uint64  `json:"pool_hits"`
	PoolOpens     uint64  `json:"pool_opens"`
	LastRttMs     float64 `json:"last_rtt_ms"`
	ServerTelemOK bool    `json:"server_telem_ok"`
	SrvCC         string  `json:"srv_cc"`
	SrvRttMs      float64 `json:"srv_rtt_ms"`
	SrvMinRttMs   float64 `json:"srv_minrtt_ms"`
	SrvCwnd       uint32  `json:"srv_cwnd"`
	SrvRetransPct float64 `json:"srv_retrans_pct"`
	SrvCpuBusy    float64 `json:"srv_cpu_busy"`
	SrvCpuSteal   float64 `json:"srv_cpu_steal"`
	SrvFqDropped  uint64  `json:"srv_fq_dropped"`
	SrvRmemMax    int64   `json:"srv_rmem_max"`
	SrvWmemMax    int64   `json:"srv_wmem_max"`
}

type TelemetrySnapshot struct {
	Schema             string        `json:"schema"`
	TsMs               int64         `json:"ts_ms"`
	UptimeS            int64         `json:"uptime_s"`
	Mode               string        `json:"mode"`
	ActiveConns        int           `json:"active_conns"`
	ClosedConns        uint64        `json:"closed_conns"`
	TotalUpBytes       int64         `json:"total_up_bytes"`
	TotalDownBytes     int64         `json:"total_down_bytes"`
	TLS                TelemetryTLS  `json:"tls"`
	SecondaryTLS       *TelemetryTLS `json:"secondary_tls,omitempty"`
	SecondaryHealth    string        `json:"secondary_health,omitempty"`
	SecondaryLatencyMs int64         `json:"secondary_latency_ms,omitempty"`
}

func validTelemetryPipeName(name string) bool {
	if strings.Contains(name, "..") {
		return false
	}
	return telemetryPipeRE.MatchString(name)
}

type telemetryProvider struct {
	startedAt time.Time
	tracker   *connTrackerManager
	tlsSrc    tlsTelemetrySource
	secTlsSrc tlsTelemetrySource

	secHealthMu sync.RWMutex
	secHealth   string
	secLatency  int64

	mu           sync.Mutex
	minInterval  time.Duration
	lastSampleAt time.Time
	lastLine     []byte
}

func newTelemetryProvider(startedAt time.Time, tracker *connTrackerManager, tlsSrc tlsTelemetrySource, secTlsSrc ...tlsTelemetrySource) *telemetryProvider {
	var sec tlsTelemetrySource
	if len(secTlsSrc) > 0 {
		sec = secTlsSrc[0]
	}
	return &telemetryProvider{
		startedAt:   startedAt,
		tracker:     tracker,
		tlsSrc:      tlsSrc,
		secTlsSrc:   sec,
		minInterval: telemetryMinInterval,
	}
}

func (p *telemetryProvider) UpdateSecondaryHealth(state string, ms int64) {
	p.secHealthMu.Lock()
	p.secHealth = state
	p.secLatency = ms
	p.secHealthMu.Unlock()
}

func (p *telemetryProvider) buildSnapshot() TelemetrySnapshot {
	now := time.Now()
	uptime := int64(now.Sub(p.startedAt).Seconds())
	if uptime < 0 {
		uptime = 0
	}
	snap := TelemetrySnapshot{
		Schema:  telemetrySchema,
		TsMs:    now.UnixMilli(),
		UptimeS: uptime,
		Mode:    flavor,
	}
	if p.tracker != nil {
		ts := p.tracker.snapshot()
		snap.ActiveConns = ts.ActiveConns
		snap.ClosedConns = ts.ClosedConns
		snap.TotalUpBytes = ts.TotalUpBytes
		snap.TotalDownBytes = ts.TotalDownBytes
	}
	if p.tlsSrc != nil {
		snap.TLS = p.tlsSrc.telemetrySnapshot()
	}
	if p.secTlsSrc != nil {
		secSnap := p.secTlsSrc.telemetrySnapshot()
		snap.SecondaryTLS = &secSnap
	}
	p.secHealthMu.RLock()
	if p.secHealth != "" {
		snap.SecondaryHealth = p.secHealth
		snap.SecondaryLatencyMs = p.secLatency
	}
	p.secHealthMu.RUnlock()
	return snap
}

func marshalBoundedSnapshot(snap TelemetrySnapshot, maxBytes int) ([]byte, error) {
	raw, err := json.Marshal(snap)
	if err != nil {
		return nil, err
	}
	if len(raw)+1 > maxBytes {
		return nil, errors.New("telemetry snapshot exceeds size cap")
	}
	return append(raw, '\n'), nil
}

func (p *telemetryProvider) snapshotLine() ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.lastLine) > 0 && p.minInterval > 0 && time.Since(p.lastSampleAt) < p.minInterval {
		return p.lastLine, nil
	}
	line, err := marshalBoundedSnapshot(p.buildSnapshot(), telemetryMaxPayloadBytes)
	if err != nil {
		return nil, err
	}
	p.lastLine = line
	p.lastSampleAt = time.Now()
	return line, nil
}

func serveTelemetryStream(ctx context.Context, rw io.ReadWriteCloser, provider *telemetryProvider) {
	defer rw.Close()
	go func() {
		<-ctx.Done()
		_ = rw.Close()
	}()
	scan := bufio.NewScanner(rw)
	scan.Buffer(make([]byte, 256), 1024)
	for scan.Scan() {
		if ctx.Err() != nil {
			return
		}
		if strings.TrimSpace(scan.Text()) != "SNAPSHOT" {
			continue
		}
		line, err := provider.snapshotLine()
		if err != nil {
			return
		}
		if _, err := rw.Write(line); err != nil {
			return
		}
	}
}

// startTelemetryIPC connects asynchronously to the host-created read-only
// telemetry named pipe specified in XINGZHOU_TELEM_PIPE. Any failure degrades
// silently and never disrupts proxy forwarding or stdin/stdout control commands.
func startTelemetryIPC(ctx context.Context, provider *telemetryProvider) {
	pipeName := strings.TrimSpace(os.Getenv(telemetryEnvVar))
	if !validTelemetryPipeName(pipeName) {
		return
	}
	pipePath := `\\.\pipe\` + pipeName
	go func() {
		var f *os.File
		var err error
		for attempt := 0; attempt < 8; attempt++ {
			if ctx.Err() != nil {
				return
			}
			f, err = os.OpenFile(pipePath, os.O_RDWR, 0)
			if err == nil {
				break
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(150 * time.Millisecond):
			}
		}
		if err != nil || f == nil {
			return
		}
		serveTelemetryStream(ctx, f, provider)
	}()
}
