package controllers

import (
	"burrow/pkg/types"
	"net"
)

const (
	maxHeartbeatEndpoints = 16
	minEndpointPort       = 1024 // keeps peers from being aimed at DNS/NTP/etc. as reflectors
)

var overlayNet = func() *net.IPNet { _, n, _ := net.ParseCIDR("100.64.0.0/10"); return n }()

// validEndpoint reports whether peers may be told to send packets to ep.
// Heartbeats are attacker-controlled input that other devices act on (hole
// punching, keepalives), so anything that is not a plausible UDP peer address
// is dropped.
func validEndpoint(ep types.Endpoint) bool {
	ip := net.ParseIP(ep.IP)
	if ip == nil || ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() || ip.IsInterfaceLocalMulticast() {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		if v4.Equal(net.IPv4bcast) || overlayNet.Contains(v4) {
			return false // broadcast, or an address inside the overlay/CGNAT range (would loop into the tunnel)
		}
	}
	if ep.Port < minEndpointPort || ep.Port > 65535 {
		return false
	}
	switch ep.Protocol {
	case "udp", "tcp":
	default:
		return false
	}
	switch ep.Type {
	case "host", "srflx", "relay":
	default:
		return false
	}
	return true
}

// SanitizeEndpoints keeps the valid endpoints (at most maxHeartbeatEndpoints,
// without duplicates) and reports how many were dropped. Dropping instead of
// rejecting keeps older clients working when one of their addresses is odd.
func SanitizeEndpoints(in []types.Endpoint) (out []types.Endpoint, dropped int) {
	seen := map[types.Endpoint]bool{}
	for _, ep := range in {
		if !validEndpoint(ep) || seen[ep] || len(out) >= maxHeartbeatEndpoints {
			dropped++
			continue
		}
		seen[ep] = true
		out = append(out, ep)
	}
	return out, dropped
}
