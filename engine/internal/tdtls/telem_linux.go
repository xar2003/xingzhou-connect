//go:build linux

package tdtls

import (
	"encoding/binary"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

type cpuSample struct {
	total uint64
	idle  uint64
	steal uint64
	at    time.Time
}

type telemCollector struct {
	wanDev string

	cpuMu     sync.Mutex
	prevCPU   cpuSample
	hasCPU    bool
	lastBusy  float64
	lastSteal float64

	fqMu        sync.Mutex
	lastFqCheck time.Time
	lastFqDrop  uint64
}

func newTelemCollector(wanDev string) *telemCollector {
	c := &telemCollector{wanDev: wanDev}
	if s, ok := readProcStat(); ok {
		c.prevCPU = s
		c.hasCPU = true
	}
	return c
}

func readProcStat() (cpuSample, bool) {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return cpuSample{}, false
	}
	line, _, _ := strings.Cut(string(data), "\n")
	fields := strings.Fields(line)
	if len(fields) < 5 || fields[0] != "cpu" {
		return cpuSample{}, false
	}
	var vals [10]uint64
	for i := 1; i < len(fields) && i <= len(vals); i++ {
		v, err := strconv.ParseUint(fields[i], 10, 64)
		if err != nil {
			return cpuSample{}, false
		}
		vals[i-1] = v
	}
	var total uint64
	for _, v := range vals {
		total += v
	}
	idle := vals[3] + vals[4] // idle + iowait
	steal := vals[7]          // steal
	return cpuSample{total: total, idle: idle, steal: steal, at: time.Now()}, true
}

func (c *telemCollector) sampleCPU() (busyPct, stealPct float64) {
	c.cpuMu.Lock()
	defer c.cpuMu.Unlock()
	nowSample, ok := readProcStat()
	if !ok {
		return c.lastBusy, c.lastSteal
	}
	if !c.hasCPU {
		c.prevCPU = nowSample
		c.hasCPU = true
		return 0, 0
	}
	if nowSample.at.Sub(c.prevCPU.at) < 500*time.Millisecond {
		return c.lastBusy, c.lastSteal
	}
	dt := nowSample.total - c.prevCPU.total
	di := nowSample.idle - c.prevCPU.idle
	ds := nowSample.steal - c.prevCPU.steal
	c.prevCPU = nowSample
	if dt > 0 {
		busy := float64(dt-di) * 100.0 / float64(dt)
		if busy < 0 {
			busy = 0
		}
		if busy > 100 {
			busy = 100
		}
		steal := float64(ds) * 100.0 / float64(dt)
		if steal < 0 {
			steal = 0
		}
		if steal > 100 {
			steal = 100
		}
		c.lastBusy = round1(busy)
		c.lastSteal = round1(steal)
	}
	return c.lastBusy, c.lastSteal
}

func readLoad1() float64 {
	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0
	}
	return round1(v)
}

func readSysctlInt64(path string) int64 {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	v, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return 0
	}
	return v
}

// fqDropped queries the Linux kernel NETLINK_ROUTE qdisc statistics directly
// with zero subprocesses, cached for 5 seconds.
func (c *telemCollector) fqDropped() uint64 {
	c.fqMu.Lock()
	defer c.fqMu.Unlock()
	if c.wanDev == "" {
		return 0
	}
	if !c.lastFqCheck.IsZero() && time.Since(c.lastFqCheck) < 5*time.Second {
		return c.lastFqDrop
	}
	c.lastFqCheck = time.Now()
	if dropped, ok := queryNetlinkFqDropped(c.wanDev); ok {
		c.lastFqDrop = dropped
	}
	return c.lastFqDrop
}

func queryNetlinkFqDropped(dev string) (uint64, bool) {
	iface, err := net.InterfaceByName(dev)
	if err != nil || iface.Index <= 0 {
		return 0, false
	}
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return 0, false
	}
	defer unix.Close(fd)

	tv := unix.Timeval{Usec: 200_000}
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &tv)

	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return 0, false
	}

	var req [nlMsgHdrLen + tcMsgLen]byte
	binary.NativeEndian.PutUint32(req[0:4], uint32(len(req)))
	binary.NativeEndian.PutUint16(req[4:6], unix.RTM_GETQDISC)
	binary.NativeEndian.PutUint16(req[6:8], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	binary.NativeEndian.PutUint32(req[8:12], 1)
	// tcmsg at offset 16: family=AF_UNSPEC(0), pad, ifindex at offset 20.
	binary.NativeEndian.PutUint32(req[20:24], uint32(iface.Index))

	if err := unix.Sendto(fd, req[:], 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return 0, false
	}

	buf := make([]byte, 16384)
	var total uint64
	found := false
	for i := 0; i < 16; i++ {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil || n < nlMsgHdrLen {
			break
		}
		chunk := buf[:n]
		if d, ok := parseNetlinkFqDropped(chunk, int32(iface.Index)); ok {
			total += d
			found = true
		}
		if hasNetlinkDone(chunk) {
			break
		}
	}
	return total, found
}

func hasNetlinkDone(msg []byte) bool {
	off := 0
	for off+nlMsgHdrLen <= len(msg) {
		nlLen := int(binary.NativeEndian.Uint32(msg[off : off+4]))
		nlType := binary.NativeEndian.Uint16(msg[off+4 : off+6])
		if nlLen < nlMsgHdrLen || off+nlLen > len(msg) {
			return true
		}
		if nlType == nlMsgTypeDone || nlType == nlMsgTypeError {
			return true
		}
		step := nlAlign4(nlLen)
		if step <= 0 {
			return true
		}
		off += step
	}
	return false
}

func (c *telemCollector) collect(tcpConn *net.TCPConn, activeSessions, uptimeS int64) ServerTelemetry {
	t := ServerTelemetry{
		ServerRev:      ServerRev,
		ActiveSessions: activeSessions,
		UptimeS:        uptimeS,
		Load1:          readLoad1(),
		RmemMax:        readSysctlInt64("/proc/sys/net/core/rmem_max"),
		WmemMax:        readSysctlInt64("/proc/sys/net/core/wmem_max"),
		FqDropped:      c.fqDropped(),
	}
	t.CpuBusy, t.CpuSteal = c.sampleCPU()

	if tcpConn != nil {
		if rc, err := tcpConn.SyscallConn(); err == nil {
			_ = rc.Control(func(fd uintptr) {
				if info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO); err == nil && info != nil {
					t.RttMs = round1(float64(info.Rtt) / 1000.0)
					t.MinRttMs = round1(float64(info.Min_rtt) / 1000.0)
					t.Cwnd = info.Snd_cwnd
					denom := info.Segs_out
					if info.Data_segs_out > 0 {
						denom = info.Data_segs_out
					}
					if denom > 0 {
						pct := float64(info.Total_retrans) * 100.0 / float64(denom)
						if pct > 100.0 {
							pct = 100.0
						}
						t.RetransPct = round1(pct)
					}
				}
				if cc, err := unix.GetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION); err == nil {
					t.CC = strings.TrimRight(cc, "\x00 ")
				}
			})
		}
	}
	return t
}
