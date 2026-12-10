//go:build linux

package main

import (
	"crypto/tls"
	"net"
	"syscall"

	"github.com/gorilla/websocket"
)

// limitUnsent caps the unsent data the kernel queues on a client's TCP socket,
// so backlog stays in our user-space queue where stale packets can be dropped.
func limitUnsent(ws *websocket.Conn, bytes int) {
	nc := ws.UnderlyingConn()
	if tc, ok := nc.(*tls.Conn); ok {
		nc = tc.NetConn()
	}
	tcp, ok := nc.(*net.TCPConn)
	if !ok {
		return
	}
	rc, err := tcp.SyscallConn()
	if err != nil {
		return
	}
	_ = rc.Control(func(fd uintptr) {
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, 25, bytes) // TCP_NOTSENT_LOWAT
	})
}
