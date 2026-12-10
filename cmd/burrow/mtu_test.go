package main

import "testing"

func TestTunMTU(t *testing.T) {
	cases := map[string]int{"": DefaultTunnelMTU, "1400": 1400, "abc": DefaultTunnelMTU, "100": DefaultTunnelMTU, "9000": DefaultTunnelMTU, " 1350 ": 1350}
	for env, want := range cases {
		t.Setenv("BURROW_MTU", env)
		if got := tunMTU(); got != want {
			t.Errorf("BURROW_MTU=%q -> %d, want %d", env, got, want)
		}
	}
	if DefaultTunnelMTU+69 > 1372 {
		t.Fatalf("default MTU %d would exceed the measured 1372-byte path via the UDP relay", DefaultTunnelMTU)
	}
}
