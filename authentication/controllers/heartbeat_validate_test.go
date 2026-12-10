package controllers

import (
	"burrow/pkg/types"
	"fmt"
	"testing"
)

func ep(ip string, port int, proto, typ string) types.Endpoint {
	return types.Endpoint{IP: ip, Port: port, Protocol: proto, Type: typ}
}

func TestSanitizeEndpoints(t *testing.T) {
	good := []types.Endpoint{
		ep("192.168.1.20", 51820, "udp", "host"),
		ep("203.0.113.7", 40123, "udp", "srflx"),
		ep("2001:db8::1", 51820, "udp", "host"),
	}
	bad := []types.Endpoint{
		ep("", 51820, "udp", "host"),
		ep("not-an-ip", 51820, "udp", "host"),
		ep("0.0.0.0", 51820, "udp", "host"),
		ep("127.0.0.1", 51820, "udp", "host"),
		ep("224.0.0.1", 51820, "udp", "host"),
		ep("255.255.255.255", 51820, "udp", "host"),
		ep("169.254.1.1", 51820, "udp", "host"),
		ep("fe80::1", 51820, "udp", "host"),
		ep("100.64.0.9", 51820, "udp", "host"), // overlay range
		ep("8.8.8.8", 53, "udp", "srflx"),      // reflector port
		ep("8.8.8.8", 70000, "udp", "srflx"),
		ep("8.8.8.8", 51820, "icmp", "srflx"),
		ep("8.8.8.8", 51820, "udp", "evil"),
	}
	out, dropped := SanitizeEndpoints(append(append([]types.Endpoint{}, good...), bad...))
	if len(out) != len(good) || dropped != len(bad) {
		t.Fatalf("kept %d dropped %d (want %d/%d): %+v", len(out), dropped, len(good), len(bad), out)
	}
}

func TestSanitizeCapsAndDedups(t *testing.T) {
	var in []types.Endpoint
	for i := 0; i < 100; i++ {
		in = append(in, ep(fmt.Sprintf("10.0.%d.1", i), 51820, "udp", "host"))
	}
	in = append(in, in[0], in[0])
	out, _ := SanitizeEndpoints(in)
	if len(out) != maxHeartbeatEndpoints {
		t.Fatalf("expected cap %d, got %d", maxHeartbeatEndpoints, len(out))
	}
	out, dropped := SanitizeEndpoints([]types.Endpoint{in[0], in[0]})
	if len(out) != 1 || dropped != 1 {
		t.Fatal("duplicates must collapse")
	}
}
