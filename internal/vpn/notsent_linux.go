//go:build linux

package vpn

import (
	"net"
	"syscall"
)

const tcpNotsentLowat = 25 // TCP_NOTSENT_LOWAT

// limitUnsent caps how much not-yet-sent data the kernel will queue on the
// relay connection. Without it the send buffer autotunes to MBs, which at
// relay speeds is seconds of stale video sitting where we cannot drop it.
func limitUnsent(tc *net.TCPConn, bytes int) {
	rc, err := tc.SyscallConn()
	if err != nil {
		return
	}
	_ = rc.Control(func(fd uintptr) {
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpNotsentLowat, bytes)
	})
}
