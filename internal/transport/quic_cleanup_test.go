package transport

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type trackingPacketConn struct {
	net.PacketConn
	closed atomic.Bool
}

func (c *trackingPacketConn) Close() error {
	c.closed.Store(true)
	return c.PacketConn.Close()
}

func TestQUICClientTransport_DialFailureClosesPacketConn(t *testing.T) {
	var created []*trackingPacketConn
	lc := &net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			return nil
		},
	}

	// Verify ListenPacket wrapping via a custom transport dial against an unreachable port
	// with a short context so tr.Dial fails quickly and closes pconn + tr.
	qct, err := NewQUICClientTransport(TransportClientConfig{
		Type:       TransportQUIC,
		RemoteAddr: "127.0.0.1:1",
		ServerName: "localhost",
		Insecure:   true,
		ListenConfig: &net.ListenConfig{
			Control: func(network, address string, c syscall.RawConn) error {
				return lc.Control(network, address, c)
			},
		},
	})
	if err != nil {
		t.Fatalf("NewQUICClientTransport: %v", err)
	}
	defer qct.Close()

	// Also exercise closeQUICResources directly with a trackingPacketConn.
	rawConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	tracked := &trackingPacketConn{PacketConn: rawConn}
	created = append(created, tracked)

	qct.mu.Lock()
	qct.handle = &quicConnHandle{pconn: tracked}
	qct.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if _, err := qct.Dial(ctx); err == nil {
		t.Fatalf("expected Dial failure to closed port")
	}
	if err := qct.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Close: %v", err)
	}
	for i, c := range created {
		if !c.closed.Load() {
			t.Fatalf("packet conn %d was not closed", i)
		}
	}
}

func TestTransportManager_CloseAllClientTransportsAndCacheKey(t *testing.T) {
	tm := NewTransportManager()
	lc1 := &net.ListenConfig{}
	lc2 := &net.ListenConfig{}

	t1, err := tm.CreateClientTransport(TransportClientConfig{
		Type:         TransportQUIC,
		RemoteAddr:   "127.0.0.1:443",
		ServerName:   "example.com",
		Insecure:     true,
		ListenConfig: lc1,
	})
	if err != nil {
		t.Fatalf("CreateClientTransport 1: %v", err)
	}
	t1Again, err := tm.CreateClientTransport(TransportClientConfig{
		Type:         TransportQUIC,
		RemoteAddr:   "127.0.0.1:443",
		ServerName:   "example.com",
		Insecure:     true,
		ListenConfig: lc1,
	})
	if err != nil {
		t.Fatalf("CreateClientTransport 1 again: %v", err)
	}
	if t1 != t1Again {
		t.Fatalf("expected same ListenConfig to reuse cached QUICClientTransport")
	}

	t2, err := tm.CreateClientTransport(TransportClientConfig{
		Type:         TransportQUIC,
		RemoteAddr:   "127.0.0.1:443",
		ServerName:   "example.com",
		Insecure:     true,
		ListenConfig: lc2,
	})
	if err != nil {
		t.Fatalf("CreateClientTransport 2: %v", err)
	}
	if t1 == t2 {
		t.Fatalf("expected distinct ListenConfig pointers to produce distinct cache entries")
	}

	tm.CloseAllClientTransports()

	if !t1.(*QUICClientTransport).closed || !t2.(*QUICClientTransport).closed {
		t.Fatalf("expected CloseAllClientTransports to close all cached transports")
	}

	t3, err := tm.CreateClientTransport(TransportClientConfig{
		Type:         TransportQUIC,
		RemoteAddr:   "127.0.0.1:443",
		ServerName:   "example.com",
		Insecure:     true,
		ListenConfig: lc1,
	})
	if err != nil {
		t.Fatalf("CreateClientTransport 3: %v", err)
	}
	if t3 == t1 {
		t.Fatalf("expected new transport after CloseAllClientTransports")
	}
}
