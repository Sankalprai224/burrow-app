//go:build linux

// Package netbind opens UDP sockets pinned to one network link, so a probe can
// measure that link alone regardless of the OS default route.
package netbind

import (
	"context"
	"net"
	"syscall"
)

// ListenOn opens a UDP socket pinned to a network interface (e.g. usb0, wlan0).
// Plain source-address binding is not enough on Linux: routing is chosen by
// destination, so traffic would still leave through the default interface.
// SO_BINDTODEVICE needs root (or CAP_NET_RAW).
func ListenOn(iface string) (net.PacketConn, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, iface)
		}); err != nil {
			return err
		}
		return serr
	}}
	return lc.ListenPacket(context.Background(), "udp", ":0")
}
