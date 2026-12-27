package main

import (
	"context"
	"net"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"
)

const healthOnlyInbound = "health-only"

type activeCounterEntry struct {
	id       uint64
	upload   *atomic.Int64
	download *atomic.Int64
}

var _ adapter.ConnectionTracker = (*connTrackerManager)(nil)

// connTrackerManager hooks sing-box's native common/trafficcontrol.Manager and
// records aggregate counters ONLY (active_conns, closed_conns, total_up_bytes,
// total_down_bytes). It deliberately omits hostnames and process names.
type connTrackerManager struct {
	*trafficcontrol.Manager

	nextID atomic.Uint64

	mu              sync.Mutex
	active          map[uint64]*activeCounterEntry
	closedTotal     uint64
	closedUpTotal   int64
	closedDownTotal int64
}

func newConnTrackerManager() *connTrackerManager {
	return &connTrackerManager{
		Manager: trafficcontrol.NewManager(),
		active:  make(map[uint64]*activeCounterEntry, 64),
	}
}

func (m *connTrackerManager) newEntry() *activeCounterEntry {
	id := m.nextID.Add(1)
	e := &activeCounterEntry{
		id:       id,
		upload:   new(atomic.Int64),
		download: new(atomic.Int64),
	}
	m.mu.Lock()
	m.active[id] = e
	m.mu.Unlock()
	return e
}

func (m *connTrackerManager) markClosed(e *activeCounterEntry) {
	if e == nil {
		return
	}
	up := e.upload.Load()
	down := e.download.Load()

	m.mu.Lock()
	if _, ok := m.active[e.id]; !ok {
		m.mu.Unlock()
		return
	}
	delete(m.active, e.id)
	m.closedTotal++
	m.closedUpTotal += up
	m.closedDownTotal += down
	m.mu.Unlock()
}

func (m *connTrackerManager) RoutedConnection(_ context.Context, conn net.Conn, metadata adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) net.Conn {
	if metadata.Inbound == healthOnlyInbound {
		return conn
	}
	entry := m.newEntry()
	// In sing-box's Router.RoutedConnection (matching common/trafficcontrol/tracker.go),
	// conn is the inbound (client/TUN) connection: Read = upload, Write = download.
	return &trackedStreamConn{
		ExtendedConn: bufio.NewInt64CounterConn(conn, []*atomic.Int64{entry.upload}, []*atomic.Int64{entry.download}),
		manager:      m,
		entry:        entry,
	}
}

func (m *connTrackerManager) RoutedPacketConnection(_ context.Context, conn N.PacketConn, metadata adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) N.PacketConn {
	if metadata.Inbound == healthOnlyInbound {
		return conn
	}
	entry := m.newEntry()
	// In sing-box's Router.RoutedPacketConnection (matching common/trafficcontrol/tracker.go),
	// conn is the inbound (client/TUN) packet connection: Read = upload, Write = download.
	return &trackedPacketConn{
		PacketConn: bufio.NewInt64CounterPacketConn(conn, []*atomic.Int64{entry.upload}, nil, []*atomic.Int64{entry.download}, nil),
		manager:    m,
		entry:      entry,
	}
}

type trackerSnapshot struct {
	ActiveConns    int
	ClosedConns    uint64
	TotalUpBytes   int64
	TotalDownBytes int64
}

func (m *connTrackerManager) snapshot() trackerSnapshot {
	m.mu.Lock()
	activeCount := len(m.active)
	var liveUp, liveDown int64
	for _, e := range m.active {
		liveUp += e.upload.Load()
		liveDown += e.download.Load()
	}
	closedTotal := m.closedTotal
	totalUp := m.closedUpTotal + liveUp
	totalDown := m.closedDownTotal + liveDown
	m.mu.Unlock()

	if m.Manager != nil {
		flowUp, flowDown := m.Manager.Total()
		totalUp += flowUp
		totalDown += flowDown
		activeCount += m.Manager.ConnectionsLen()
		closedTotal += uint64(len(m.Manager.ClosedConnections()))
	}

	return trackerSnapshot{
		ActiveConns:    activeCount,
		ClosedConns:    closedTotal,
		TotalUpBytes:   totalUp,
		TotalDownBytes: totalDown,
	}
}

type trackedStreamConn struct {
	N.ExtendedConn
	manager   *connTrackerManager
	entry     *activeCounterEntry
	closeOnce sync.Once
}

func (c *trackedStreamConn) Close() error {
	c.closeOnce.Do(func() {
		c.manager.markClosed(c.entry)
	})
	return c.ExtendedConn.Close()
}

func (c *trackedStreamConn) Upstream() any           { return c.ExtendedConn }
func (c *trackedStreamConn) ReaderReplaceable() bool { return true }
func (c *trackedStreamConn) WriterReplaceable() bool { return true }

type trackedPacketConn struct {
	N.PacketConn
	manager   *connTrackerManager
	entry     *activeCounterEntry
	closeOnce sync.Once
}

func (c *trackedPacketConn) Close() error {
	c.closeOnce.Do(func() {
		c.manager.markClosed(c.entry)
	})
	return c.PacketConn.Close()
}

func (c *trackedPacketConn) Upstream() any           { return c.PacketConn }
func (c *trackedPacketConn) ReaderReplaceable() bool { return true }
func (c *trackedPacketConn) WriterReplaceable() bool { return true }
