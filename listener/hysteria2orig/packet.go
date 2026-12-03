package hysteria2orig

import (
	"net"
	"os"
	"sync"
	"time"

	"github.com/metacubex/sing/common/buf"
	M "github.com/metacubex/sing/common/metadata"
	"github.com/metacubex/sing/common/network"
)

// packetConn joins a UDP session of the original server (hyserver.UDPConn: WriteTo takes the
// client's packets, ReadFrom gives it the answers) with the sing ListenerHandler, which reads
// the client's packets with ReadPacket and writes the answers with WritePacket.
type packetConn struct {
	local, remote net.Addr

	up   chan packet // from the client, to the tunnel
	down chan packet // from the tunnel, to the client

	closeOnce sync.Once
	closed    chan struct{}

	mu           sync.Mutex
	readDeadline time.Time
}

type packet struct {
	data []byte
	addr M.Socksaddr
}

// queue bounds the packets in flight each way; a full queue drops, as a UDP socket would.
const queue = 128

func newPacketConn(local, remote net.Addr) *packetConn {
	return &packetConn{
		local:  local,
		remote: remote,
		up:     make(chan packet, queue),
		down:   make(chan packet, queue),
		closed: make(chan struct{}),
	}
}

var (
	_ network.PacketConn = (*packetConn)(nil)
)

// WriteTo is a packet of the client to addr (hyserver.UDPConn).
func (c *packetConn) WriteTo(b []byte, addr string) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	p := packet{data: append([]byte(nil), b...), addr: M.ParseSocksaddr(addr)}
	select {
	case c.up <- p:
	default: // the tunnel is behind: drop
	}
	return len(b), nil
}

// ReadFrom is an answer for the client and where it came from (hyserver.UDPConn).
func (c *packetConn) ReadFrom(b []byte) (int, string, error) {
	select {
	case p := <-c.down:
		return copy(b, p.data), p.addr.String(), nil
	case <-c.closed:
		return 0, "", net.ErrClosed
	}
}

// ReadPacket is the client's next packet for the tunnel (network.PacketReader).
func (c *packetConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	c.mu.Lock()
	dl := c.readDeadline
	c.mu.Unlock()
	var timeout <-chan time.Time
	if !dl.IsZero() {
		d := time.Until(dl)
		if d <= 0 {
			return M.Socksaddr{}, os.ErrDeadlineExceeded
		}
		t := time.NewTimer(d)
		defer t.Stop()
		timeout = t.C
	}
	select {
	case p := <-c.up:
		_, err := buffer.Write(p.data)
		return p.addr, err
	case <-c.closed:
		return M.Socksaddr{}, net.ErrClosed
	case <-timeout:
		return M.Socksaddr{}, os.ErrDeadlineExceeded
	}
}

// WritePacket is an answer from destination for the client (network.PacketWriter).
func (c *packetConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	select {
	case <-c.closed:
		return net.ErrClosed
	default:
	}
	p := packet{data: append([]byte(nil), buffer.Bytes()...), addr: destination}
	select {
	case c.down <- p:
	default: // the client is behind: drop
	}
	return nil
}

func (c *packetConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

func (c *packetConn) LocalAddr() net.Addr  { return c.local }
func (c *packetConn) RemoteAddr() net.Addr { return c.remote }

func (c *packetConn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }

func (c *packetConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.mu.Unlock()
	return nil
}

func (c *packetConn) SetWriteDeadline(time.Time) error { return nil }
