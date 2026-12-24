// The only outer socket is one UDP4 socket. No wildcard, dual-stack or fallback bind.
package udpbind

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

type Bind struct {
	Pin         func(*net.ListenConfig, netip.Addr, int) error
	mu          sync.Mutex
	socket      *net.UDPConn
	Local, Peer netip.AddrPort // a zero Peer port permits authenticated client port changes
	Index       int
	Rx, Tx      atomic.Uint64
}

func (b *Bind) allowed(ap netip.AddrPort) bool {
	return ap.Addr() == b.Peer.Addr() && ap.Port() != 0 && (b.Peer.Port() == 0 || ap.Port() == b.Peer.Port())
}
func (b *Bind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.socket != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	if !b.Local.Addr().Is4() || b.Local.Addr().IsUnspecified() || !b.Peer.Addr().Is4() || b.Peer.Addr().IsUnspecified() ||
		(b.Local.Port() != 0 && port != 0 && port != b.Local.Port()) || (b.Local.Addr().IsLoopback() != b.Peer.Addr().IsLoopback()) {
		return nil, 0, errors.New("address policy")
	}
	lc := net.ListenConfig{}
	if b.Pin != nil {
		if err := b.Pin(&lc, b.Local.Addr(), b.Index); err != nil {
			return nil, 0, err
		}
	}
	pc, e := lc.ListenPacket(context.Background(), "udp4", b.Local.String())
	if e != nil {
		return nil, 0, e
	}
	u := pc.(*net.UDPConn)
	b.socket = u
	read := func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		for {
			n, ap, e := u.ReadFromUDPAddrPort(bufs[0])
			if e != nil {
				return 0, e
			}
			if n == 0 || !b.allowed(ap) {
				continue
			}
			b.Rx.Add(uint64(n))
			sizes[0] = n
			eps[0] = &conn.StdNetEndpoint{AddrPort: ap}
			return 1, nil
		}
	}
	return []conn.ReceiveFunc{read}, u.LocalAddr().(*net.UDPAddr).AddrPort().Port(), nil
}
func (b *Bind) Address() netip.AddrPort {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.socket == nil {
		return netip.AddrPort{}
	}
	return b.socket.LocalAddr().(*net.UDPAddr).AddrPort()
}
func (b *Bind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.socket == nil {
		return nil
	}
	e := b.socket.Close()
	b.socket = nil
	return e
}
func (b *Bind) BatchSize() int { return 1 }
func (b *Bind) SetMark(v uint32) error {
	if v != 0 {
		return errors.New("mark")
	}
	return nil
}
func (b *Bind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, e := netip.ParseAddrPort(s)
	if e != nil || !b.allowed(ap) {
		return nil, conn.ErrWrongEndpointType
	}
	return &conn.StdNetEndpoint{AddrPort: ap}, nil
}
func (b *Bind) Send(bufs [][]byte, ep conn.Endpoint) error {
	target, ok := ep.(*conn.StdNetEndpoint)
	if !ok || !b.allowed(target.AddrPort) {
		return conn.ErrWrongEndpointType
	}
	b.mu.Lock()
	u := b.socket
	b.mu.Unlock()
	if u == nil {
		return net.ErrClosed
	}
	for _, p := range bufs {
		n, e := u.WriteToUDPAddrPort(p, target.AddrPort)
		if e != nil {
			return e
		}
		b.Tx.Add(uint64(n))
	}
	return nil
}
