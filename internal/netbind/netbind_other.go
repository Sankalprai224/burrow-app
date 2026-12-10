//go:build !linux

// Package netbind opens UDP sockets pinned to one network link.
package netbind

import (
	"errors"
	"net"
)

// ListenOn binds to a local IP address (Windows/macOS have no SO_BINDTODEVICE).
// If both links still leave through one adapter, lower that adapter's route
// metric or use separate subnets; the combined result will show it (no gain).
func ListenOn(addr string) (net.PacketConn, error) {
	if net.ParseIP(addr) == nil {
		return nil, errors.New("on this OS pass the phone's local IP address, not an interface name")
	}
	return net.ListenPacket("udp", net.JoinHostPort(addr, "0"))
}
