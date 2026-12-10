package main

import (
	"fmt"
	"log"
	"net"
	"sort"
	"strings"
)

// Cross-account peers are restricted on THIS device:
//
//	guest  - another account's device granted access to us: it may reach only
//	         the ports in peer.Inbound.
//	shared - another account's device shared with us: we may connect out to it,
//	         but it must never open connections to us.
//
// WireGuard itself is flat, so the restriction is a firewall on the tunnel
// interface. If it cannot be installed, those peers are dropped (fail closed).

func isCrossAccount(p PeerInfo) bool { return p.Access == "guest" || p.Access == "shared" }

func peerIP(p PeerInfo) string {
	ip := net.ParseIP(strings.Split(p.ID, "/")[0])
	if ip == nil || ip.To4() == nil {
		return ""
	}
	return ip.To4().String()
}

func portSet(rules []PortRule, proto string) string {
	var parts []string
	for _, r := range rules {
		if r.Proto != proto || r.From < 1 || r.To > 65535 || r.From > r.To {
			continue
		}
		if r.From == r.To {
			parts = append(parts, fmt.Sprint(r.From))
		} else {
			parts = append(parts, fmt.Sprintf("%d-%d", r.From, r.To))
		}
	}
	return strings.Join(parts, ", ")
}

// guardRuleset renders the nftables ruleset for the given peers ("" when no
// peer needs restricting). Exported for tests; deterministic output.
func guardRuleset(iface string, peers []PeerInfo) string {
	var cross []PeerInfo
	for _, p := range peers {
		if isCrossAccount(p) && peerIP(p) != "" {
			cross = append(cross, p)
		}
	}
	if len(cross) == 0 {
		return ""
	}
	sort.Slice(cross, func(i, j int) bool { return peerIP(cross[i]) < peerIP(cross[j]) })

	var b strings.Builder
	b.WriteString("add table inet burrow_guard\ndelete table inet burrow_guard\n")
	b.WriteString("table inet burrow_guard {\n  chain input {\n    type filter hook input priority -5; policy accept;\n")
	for _, p := range cross {
		ip := peerIP(p)
		match := fmt.Sprintf("iifname %q ip saddr %s", iface, ip)
		fmt.Fprintf(&b, "    %s ct state established,related accept\n", match)
		if p.Access == "guest" {
			if s := portSet(p.Inbound, "tcp"); s != "" {
				fmt.Fprintf(&b, "    %s tcp dport { %s } accept\n", match, s)
			}
			if s := portSet(p.Inbound, "udp"); s != "" {
				fmt.Fprintf(&b, "    %s udp dport { %s } accept\n", match, s)
			}
		}
		fmt.Fprintf(&b, "    %s drop\n", match)
	}
	b.WriteString("  }\n}\n")
	return b.String()
}

// enforceGuestPolicy installs the guard for the poll's peers and returns the
// peers that may be configured. When the guard cannot be installed, every
// cross-account peer is removed from the list rather than left unrestricted.
func enforceGuestPolicy(iface string, peers []PeerInfo, apply func(iface string, peers []PeerInfo) error) []PeerInfo {
	cross := 0
	for _, p := range peers {
		if isCrossAccount(p) {
			cross++
		}
	}
	err := apply(iface, peers)
	if err == nil {
		return peers
	}
	if cross == 0 {
		return peers // nothing needed restricting; a failed cleanup is not fatal
	}
	log.Printf("SECURITY: could not install the guest firewall (%v); ignoring %d shared/guest peer(s) until it works", err, cross)
	kept := make([]PeerInfo, 0, len(peers)-cross)
	for _, p := range peers {
		if !isCrossAccount(p) {
			kept = append(kept, p)
		}
	}
	return kept
}
