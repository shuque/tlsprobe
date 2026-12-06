// Package testserver provides in-process loopback servers and a test CA
// for tlsprobe's tests. Nothing here contacts a real server.
package testserver

import (
	"crypto/tls"
	"net"
	"net/netip"
	"sync"
	"testing"
)

// StartRaw listens on 127.0.0.1:0 and runs handle in a goroutine for
// each accepted connection. The server closes conn when handle returns.
func StartRaw(t testing.TB, handle func(net.Conn)) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("testserver: listen: %v", err)
	}
	var (
		mu    sync.Mutex
		conns []net.Conn
		wg    sync.WaitGroup
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				handle(c)
			}()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		for _, c := range conns {
			c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	return ln.Addr().(*net.TCPAddr).AddrPort()
}

// StartTLS runs a TLS server: it handshakes with cfg, writes "ok\n"
// and closes.
func StartTLS(t testing.TB, cfg *tls.Config) netip.AddrPort {
	t.Helper()
	return StartRaw(t, func(c net.Conn) {
		tc := tls.Server(c, cfg)
		if err := tc.Handshake(); err != nil {
			return
		}
		tc.Write([]byte("ok\n"))
		tc.Close()
	})
}
