//go:build !linux

package tdtls

import "net"

type telemCollector struct {
	wanDev string
}

func newTelemCollector(wanDev string) *telemCollector {
	return &telemCollector{wanDev: wanDev}
}

func (c *telemCollector) collect(_ *net.TCPConn, activeSessions, uptimeS int64) ServerTelemetry {
	return ServerTelemetry{
		ServerRev:      ServerRev,
		CC:             "loopback",
		RttMs:          0.5,
		MinRttMs:       0.5,
		Cwnd:           64,
		RetransPct:     0.0,
		CpuBusy:        1.0,
		CpuSteal:       0.0,
		Load1:          0.0,
		FqDropped:      0,
		RmemMax:        4194304,
		WmemMax:        4194304,
		ActiveSessions: activeSessions,
		UptimeS:        uptimeS,
	}
}
