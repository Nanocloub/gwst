package compat

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestConnectWithConfig_StalledHandshakeHonorsContext(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	defer func() {
		for len(accepted) > 0 {
			c := <-accepted
			_ = c.Close()
		}
	}()

	for _, useTLS := range []bool{false, true} {
		name := "ws"
		if useTLS {
			name = "wss"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()

			start := time.Now()
			conn, err := ConnectWithConfig(ctx, ConnectConfig{
				ConnectAddrConfig: ConnectAddrConfig{
					Addr: ln.Addr().String(),
				},
				ConnectDialConfig: ConnectDialConfig{
					TLS:        useTLS,
					Insecure:   true,
					ServerName: "localhost",
				},
			})
			elapsed := time.Since(start)
			if err == nil {
				_ = conn.Close()
				t.Fatalf("expected error on stalled handshake, got nil")
			}
			if elapsed > 2*time.Second {
				t.Fatalf("handshake took too long to abort: %v (err=%v)", elapsed, err)
			}
		})
	}
}
