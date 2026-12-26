package tdtls

import (
	"math"
	"net"
	"time"
)

// ServerTelemetry matches the CMD_TELEM JSON schema in xingzhou-contract/v1.
type ServerTelemetry struct {
	ServerRev      string  `json:"server_rev"`
	CC             string  `json:"cc"`
	RttMs          float64 `json:"rtt_ms"`
	MinRttMs       float64 `json:"minrtt_ms"`
	Cwnd           uint32  `json:"cwnd"`
	RetransPct     float64 `json:"retrans_pct"`
	CpuBusy        float64 `json:"cpu_busy"`
	CpuSteal       float64 `json:"cpu_steal"`
	Load1          float64 `json:"load1"`
	FqDropped      uint64  `json:"fq_dropped"`
	RmemMax        int64   `json:"rmem_max"`
	WmemMax        int64   `json:"wmem_max"`
	ActiveSessions int64   `json:"active_sessions"`
	UptimeS        int64   `json:"uptime_s"`
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

func (s *Server) collectTelemetry(tcpConn *net.TCPConn) ServerTelemetry {
	uptime := int64(time.Since(s.startedAt).Seconds())
	if uptime < 0 {
		uptime = 0
	}
	return s.telem.collect(tcpConn, s.activeSessions.Load(), uptime)
}
