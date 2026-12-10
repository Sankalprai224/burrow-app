package main

// The addresses this device offers to peers, and what its NAT looks like.

import (
	"net"
	"net/netip"
	"strings"
	"sync"
)

// Two independent STUN servers: if they see different ports for the same
// socket, the NAT picks a new one per destination, which defeats most punching.
var stunServers = []string{"stun.l.google.com:19302", "stun.cloudflare.com:3478"}

const maxHostCandidates = 12 // the server keeps 16 in total

var (
	natMu     sync.Mutex
	natMapped []Endpoint // what each STUN server saw, in order
)

func setMapped(eps []Endpoint) {
	natMu.Lock()
	defer natMu.Unlock()
	natMapped = eps
}

func mappedAddrs() []Endpoint {
	natMu.Lock()
	defer natMu.Unlock()
	return append([]Endpoint(nil), natMapped...)
}

func natType(mapped []Endpoint) string {
	switch {
	case len(mapped) < 2:
		return "Unknown"
	case mapped[0].IP == mapped[1].IP && mapped[0].Port == mapped[1].Port:
		return "Easy (one port for everyone)"
	}
	return "Strict (new port per destination)"
}

// tunnelInterface reports interfaces that must not be offered: a path through
// another VPN, or through ourselves, is not a real path.
func tunnelInterface(name, own string) bool {
	n := strings.ToLower(name)
	return n == strings.ToLower(own) || strings.HasPrefix(n, "tailscale") || strings.HasPrefix(n, "wg") || n == "burrow"
}

// offerable filters one local address. IPv6 matters: many mobile networks give
// every device a public IPv6 address while IPv4 sits behind carrier NAT.
func offerable(ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	if ip.Is4() {
		return !netip.MustParsePrefix("100.64.0.0/10").Contains(ip)
	}
	return !netip.MustParsePrefix("fd7a:115c:a1e0::/48").Contains(ip) // Tailscale
}

// hostCandidates returns local addresses, public IPv6 first.
func hostCandidates() []Endpoint {
	var v6, v4 []Endpoint
	ifaces, _ := net.Interfaces()
	for _, i := range ifaces {
		if i.Flags&net.FlagUp == 0 || tunnelInterface(i.Name, ifaceName) {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(n.IP)
			if !ok || !offerable(ip) {
				continue
			}
			ep := Endpoint{IP: ip.Unmap().String(), Port: listenPort, Protocol: "udp", Type: "host"}
			if ip.Unmap().Is6() {
				v6 = append(v6, ep)
			} else {
				v4 = append(v4, ep)
			}
		}
	}
	if len(v6) > maxHostCandidates/2 {
		v6 = v6[:maxHostCandidates/2]
	}
	out := append(v6, v4...)
	if len(out) > maxHostCandidates {
		out = out[:maxHostCandidates]
	}
	return out
}

func addrPorts(eps []Endpoint) []netip.AddrPort {
	var out []netip.AddrPort
	for _, ep := range eps {
		if ep.Protocol != "udp" || ep.Port <= 0 || ep.Port > 65535 {
			continue
		}
		if ip, err := netip.ParseAddr(ep.IP); err == nil {
			out = append(out, netip.AddrPortFrom(ip.Unmap(), uint16(ep.Port)))
		}
	}
	return out
}
