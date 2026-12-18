package dispatcher

import (
	"net"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// The wrappers below tell the limiter that bytes are moving on a connection, so an address whose
// connections have gone silent (a phone that left for another network) stops counting as online.
// touch is the function limiter.Watch returned. An error from it, an address that went idle, lost
// its place to another and then tried to move traffic again, closes the connection.

type activityConn struct {
	net.Conn
	touch func() error
}

func (c *activityConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		if terr := c.touch(); terr != nil {
			c.Conn.Close()
			return 0, terr
		}
	}
	return n, err
}

func (c *activityConn) Write(b []byte) (int, error) {
	if len(b) > 0 {
		if terr := c.touch(); terr != nil {
			c.Conn.Close()
			return 0, terr
		}
	}
	return c.Conn.Write(b)
}

func (c *activityConn) Upstream() any { return c.Conn }

type activityPacketConn struct {
	N.PacketConn
	touch func() error
}

func (c *activityPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	destination, err := c.PacketConn.ReadPacket(buffer)
	if err == nil {
		if terr := c.touch(); terr != nil {
			c.PacketConn.Close()
			return destination, terr
		}
	}
	return destination, err
}

func (c *activityPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	if terr := c.touch(); terr != nil {
		buffer.Release()
		c.PacketConn.Close()
		return terr
	}
	return c.PacketConn.WritePacket(buffer, destination)
}

func (c *activityPacketConn) Upstream() any { return c.PacketConn }
