package main

import (
	"net/netip"
	"testing"
)

func TestCandidatesAndNATType(t *testing.T) {
	for ip, want := range map[string]bool{
		"192.168.1.4": true, "2409:40e4:111d::1": true, "fd00::1": true,
		"100.64.0.3": false, "fe80::1": false, "127.0.0.1": false, "::1": false,
		"fd7a:115c:a1e0::5": false, "::ffff:100.64.0.1": false,
	} {
		if got := offerable(netip.MustParseAddr(ip)); got != want {
			t.Errorf("offerable(%s) = %v", ip, got)
		}
	}
	for name, want := range map[string]bool{"wlan0": false, "eth0": false, "wg0": true, "tailscale0": true, "Burrow": true} {
		if got := tunnelInterface(name, "wg0"); got != want {
			t.Errorf("tunnelInterface(%s) = %v", name, got)
		}
	}
	a, b := Endpoint{IP: "1.2.3.4", Port: 1000, Protocol: "udp"}, Endpoint{IP: "1.2.3.4", Port: 1001, Protocol: "udp"}
	if natType([]Endpoint{a, a})[:4] != "Easy" || natType([]Endpoint{a, b})[:6] != "Strict" || natType([]Endpoint{a}) != "Unknown" {
		t.Error("wrong NAT type")
	}
	got := addrPorts([]Endpoint{{IP: "2001:db8::1", Port: 5, Protocol: "udp"}, {IP: "x", Port: 5, Protocol: "udp"}, {IP: "1.1.1.1", Port: 5, Protocol: "tcp"}})
	if len(got) != 1 || got[0].String() != "[2001:db8::1]:5" {
		t.Errorf("addrPorts = %v", got)
	}
}
