// Package gateway terminates authoritatively authenticated peer traffic in a
// process-local IPv4 stack. No host TUN, raw socket, IP forwarding or NAT rule.
package gateway

import (
	"context"
	"errors"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/xar2003/xingzhou-connect/engine/internal/addresses"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

type Forward func(ctx context.Context, network string, target netip.AddrPort, client net.Conn)
type Link struct {
	stack     *stack.Stack
	endpoint  *channel.Endpoint
	events    chan tun.Event
	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
	forward   Forward
	slots     chan struct{}
	client    netip.Addr
}

var _ tun.Device = (*Link)(nil)

const (
	MTU              = 1380
	maxSlots         = 2048
	tcpIdleTimeout   = 10 * time.Minute
	udpIdleTimeout   = 60 * time.Second
	dnsUDPTimeout    = 20 * time.Second
	deadlineThrottle = time.Second
)

var relayBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 65536)
		return &b
	},
}

func New(client netip.Addr, forward Forward) (*Link, error) {
	if !client.Is4() || forward == nil {
		return nil, errors.New("gateway configuration")
	}
	ctx, cancel := context.WithCancel(context.Background())
	link := &Link{
		ctx:      ctx,
		cancel:   cancel,
		events:   make(chan tun.Event),
		endpoint: channel.New(1024, MTU, ""),
		client:   client,
		slots:    make(chan struct{}, maxSlots),
		forward:  forward,
	}
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	link.stack = s
	sack := tcpip.TCPSACKEnabled(true)
	moderate := tcpip.TCPModerateReceiveBufferOption(true)
	if s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack) != nil ||
		s.SetTransportProtocolOption(tcp.ProtocolNumber, &moderate) != nil ||
		s.CreateNIC(1, link.endpoint) != nil ||
		s.SetPromiscuousMode(1, true) != nil ||
		s.SetSpoofing(1, true) != nil {
		link.Close()
		return nil, errors.New("network stack unavailable")
	}
	s.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: 1})
	fwdTCP := tcp.NewForwarder(s, 0, 256, link.acceptTCP)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, fwdTCP.HandlePacket)
	fwdUDP := udp.NewForwarder(s, link.acceptUDP)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, fwdUDP.HandlePacket)
	return link, nil
}

func (l *Link) Name() (string, error)    { return "internal", nil }
func (l *Link) MTU() (int, error)        { return MTU, nil }
func (l *Link) BatchSize() int           { return 1 }
func (l *Link) File() *os.File           { return nil }
func (l *Link) Events() <-chan tun.Event { return l.events }
func (l *Link) Close() error {
	l.closeOnce.Do(func() { l.cancel(); close(l.events); l.stack.Close(); l.endpoint.Close() })
	return nil
}
func (l *Link) Read(p [][]byte, sizes []int, offset int) (int, error) {
	pkt := l.endpoint.ReadContext(l.ctx)
	if pkt == nil {
		return 0, os.ErrClosed
	}
	defer pkt.DecRef()
	view := pkt.ToView()
	defer view.Release()
	if len(p[0])-offset < view.Size() {
		return 0, io.ErrShortBuffer
	}
	sizes[0] = copy(p[0][offset:], view.AsSlice())
	return 1, nil
}
func (l *Link) Write(p [][]byte, offset int) (int, error) {
	for i, data := range p {
		if l.ctx.Err() != nil {
			return i, os.ErrClosed
		}
		if len(data) < offset+20 {
			continue
		}
		data = data[offset:]
		if data[0]>>4 != 4 || [4]byte(data[12:16]) != l.client.As4() {
			continue
		}
		// The WireGuard device will reuse its buffer immediately.
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), data...))})
		l.endpoint.InjectInbound(header.IPv4ProtocolNumber, pkt)
		pkt.DecRef()
	}
	return len(p), nil
}
func (l *Link) target(id stack.TransportEndpointID) (netip.AddrPort, bool) {
	remote, ok := netip.AddrFromSlice(id.RemoteAddress.AsSlice())
	if !ok || remote != l.client {
		return netip.AddrPort{}, false
	}
	local, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	if !ok || !local.Is4() || id.LocalPort == 0 {
		return netip.AddrPort{}, false
	}
	select {
	case l.slots <- struct{}{}:
		return netip.AddrPortFrom(local, id.LocalPort), true
	default:
		return netip.AddrPort{}, false
	}
}
func (l *Link) handle(network string, to netip.AddrPort, conn net.Conn) {
	defer func() { conn.Close(); <-l.slots }()
	l.forward(l.ctx, network, to, conn)
}
func (l *Link) acceptTCP(req *tcp.ForwarderRequest) {
	dst, ok := l.target(req.ID())
	if !ok {
		req.Complete(true)
		return
	}
	var wq waiter.Queue
	ep, e := req.CreateEndpoint(&wq)
	req.Complete(e != nil)
	if e != nil {
		<-l.slots
		return
	}
	go l.handle("tcp4", dst, gonet.NewTCPConn(&wq, ep))
}
func (l *Link) acceptUDP(req *udp.ForwarderRequest) {
	dst, ok := l.target(req.ID())
	if !ok {
		return
	}
	var wq waiter.Queue
	ep, e := req.CreateEndpoint(&wq)
	if e != nil {
		<-l.slots
		return
	}
	go l.handle("udp4", dst, gonet.NewUDPConn(l.stack, &wq, ep))
}

func Public(ip netip.Addr) bool { return addresses.Public(ip) }
func PublicForward(own []netip.Addr) Forward {
	blocked := make(map[netip.Addr]bool)
	for _, addr := range own {
		blocked[addr.Unmap()] = true
	}
	return func(ctx context.Context, network string, to netip.AddrPort, in net.Conn) {
		if !Public(to.Addr()) || blocked[to.Addr()] || to.Port() == 0 {
			return
		}
		dialer := net.Dialer{Timeout: 10 * time.Second, KeepAlive: 60 * time.Second}
		out, e := dialer.DialContext(ctx, network, to.String())
		if e != nil {
			return
		}
		defer out.Close()
		datagram := network == "udp4"
		timeout := tcpIdleTimeout
		if datagram {
			timeout = udpIdleTimeout
			if to.Port() == 53 {
				timeout = dnsUDPTimeout
			}
		}
		RelayWithTimeout(ctx, in, out, datagram, timeout)
	}
}

// Refresh per-direction read deadlines without concurrent SetDeadline races.
// Never merge datagrams.
func Relay(ctx context.Context, left, right net.Conn, datagram bool) {
	timeout := tcpIdleTimeout
	if datagram {
		timeout = udpIdleTimeout
	}
	RelayWithTimeout(ctx, left, right, datagram, timeout)
}

func RelayWithTimeout(ctx context.Context, left, right net.Conn, datagram bool, timeout time.Duration) {
	if timeout <= 0 {
		timeout = tcpIdleTimeout
		if datagram {
			timeout = udpIdleTimeout
		}
	}
	throttle := deadlineThrottle
	if half := timeout / 2; half < throttle {
		throttle = half
	}
	stop := context.AfterFunc(ctx, func() { left.Close(); right.Close() })
	defer stop()
	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())
	var aborted atomic.Bool
	done := make(chan struct{}, 2)
	pump := func(a, b net.Conn) {
		defer func() { done <- struct{}{} }()
		bp := relayBufPool.Get().(*[]byte)
		defer relayBufPool.Put(bp)
		buf := *bp
		var lastReadSet, lastWriteSet time.Time
		for {
			now := time.Now()
			if lastReadSet.IsZero() || now.Sub(lastReadSet) >= throttle {
				_ = a.SetReadDeadline(now.Add(timeout))
				lastReadSet = now
			}
			size, e := a.Read(buf)
			if size > 0 || (datagram && e == nil) {
				writeNow := time.Now()
				if lastWriteSet.IsZero() || writeNow.Sub(lastWriteSet) >= throttle {
					_ = b.SetWriteDeadline(writeNow.Add(timeout))
					lastWriteSet = writeNow
				}
				n, err := b.Write(buf[:size])
				if err != nil || n != size {
					aborted.Store(true)
					break
				}
				lastActivity.Store(time.Now().UnixNano())
			}
			if e != nil {
				var ne net.Error
				if errors.As(e, &ne) && ne.Timeout() && ctx.Err() == nil {
					if elapsed := time.Since(time.Unix(0, lastActivity.Load())); elapsed < timeout {
						remaining := timeout - elapsed
						_ = a.SetReadDeadline(time.Now().Add(remaining))
						lastReadSet = time.Now()
						continue
					}
				}
				if !errors.Is(e, io.EOF) {
					aborted.Store(true)
				}
				break
			}
		}
		if !aborted.Load() {
			if t, ok := b.(interface{ CloseWrite() error }); !datagram && ok {
				_ = t.CloseWrite()
			}
		}
	}
	go pump(left, right)
	go pump(right, left)
	stallTimer := time.NewTimer(timeout)
	defer stallTimer.Stop()
	firstDone := false
	for !firstDone {
		select {
		case <-done:
			firstDone = true
		case <-ctx.Done():
			left.Close()
			right.Close()
			<-done
			<-done
			return
		case <-stallTimer.C:
			elapsed := time.Since(time.Unix(0, lastActivity.Load()))
			if elapsed >= timeout {
				aborted.Store(true)
				left.Close()
				right.Close()
				<-done
				<-done
				return
			}
			stallTimer.Reset(timeout - elapsed)
		}
	}
	if !datagram && !aborted.Load() {
		halfCloseWait := 20 * time.Second
		if timeout < halfCloseWait {
			halfCloseWait = timeout
		}
		halfTimer := time.NewTimer(halfCloseWait)
		select {
		case <-done:
			halfTimer.Stop()
			return
		case <-ctx.Done():
			halfTimer.Stop()
		case <-halfTimer.C:
		}
	}
	left.Close()
	right.Close()
	<-done
}
