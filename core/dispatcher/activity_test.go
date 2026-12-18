package dispatcher

import (
	"errors"
	"net"
	"testing"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// sinkConn takes every write.
type sinkConn struct{ net.Conn }

func (sinkConn) Write(b []byte) (int, error) { return len(b), nil }

// Traffic is noted when bytes move, in either direction, and not for an empty write.
func TestActivityConnNotesTraffic(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	touches := 0
	c := &activityConn{Conn: a, touch: func() error { touches++; return nil }}

	go b.Write([]byte("hello"))
	p := make([]byte, 5)
	if n, err := c.Read(p); err != nil || n != 5 {
		t.Fatalf("read %d bytes, err %v", n, err)
	}
	go func() { tmp := make([]byte, 5); b.Read(tmp) }()
	if n, err := c.Write([]byte("world")); err != nil || n != 5 {
		t.Fatalf("wrote %d bytes, err %v", n, err)
	}

	// an empty write moves nothing: not traffic (a pipe would wait for a reader, so a stub takes it)
	empty := &activityConn{Conn: sinkConn{}, touch: func() error { touches++; return nil }}
	empty.Write(nil)

	if touches != 2 {
		t.Errorf("%d touches, want 2 (a read and a write)", touches)
	}
}

// An address that was turned away has its connection closed and nothing passes.
func TestActivityConnClosesATurnedAwayAddress(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	away := errors.New("turned away")
	c := &activityConn{Conn: a, touch: func() error { return away }}

	if n, err := c.Write([]byte("x")); !errors.Is(err, away) || n != 0 {
		t.Errorf("write: %d bytes, err %v", n, err)
	}
	if _, err := a.Write([]byte("y")); err == nil {
		t.Error("the connection was not closed")
	}
}

type fakePacketConn struct {
	N.PacketConn
	read, wrote, closed int
}

func (f *fakePacketConn) ReadPacket(*buf.Buffer) (M.Socksaddr, error) {
	f.read++
	return M.Socksaddr{}, nil
}
func (f *fakePacketConn) WritePacket(b *buf.Buffer, _ M.Socksaddr) error {
	f.wrote++
	b.Release()
	return nil
}
func (f *fakePacketConn) Close() error { f.closed++; return nil }

// Packets count as traffic too, and a turned-away address ends the connection.
func TestActivityPacketConn(t *testing.T) {
	inner := &fakePacketConn{}
	touches := 0
	c := &activityPacketConn{PacketConn: inner, touch: func() error { touches++; return nil }}

	if _, err := c.ReadPacket(buf.New()); err != nil {
		t.Fatal(err)
	}
	if err := c.WritePacket(buf.New(), M.Socksaddr{}); err != nil {
		t.Fatal(err)
	}
	if touches != 2 || inner.read != 1 || inner.wrote != 1 {
		t.Errorf("touches %d, read %d, wrote %d", touches, inner.read, inner.wrote)
	}

	away := errors.New("turned away")
	c.touch = func() error { return away }
	if err := c.WritePacket(buf.New(), M.Socksaddr{}); !errors.Is(err, away) || inner.wrote != 1 || inner.closed != 1 {
		t.Errorf("write after being turned away: err %v, wrote %d, closed %d", err, inner.wrote, inner.closed)
	}
}
