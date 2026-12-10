package main

import "testing"

func TestTrustedOwnPeer(t *testing.T) {
	peers := []PeerSnap{
		{OverlayIP: "100.64.0.2/32", Access: ""},
		{OverlayIP: "100.64.0.3", Access: "own"},
		{OverlayIP: "100.64.0.4", Access: "guest"},
		{OverlayIP: "100.64.0.5", Access: "shared"},
	}
	for ip, want := range map[string]bool{"100.64.0.2": true, "100.64.0.3": true, "100.64.0.4": false, "100.64.0.5": false, "100.64.0.9": false} {
		if got := trustedOwnPeer(peers, ip); got != want {
			t.Errorf("%s: %v want %v", ip, got, want)
		}
	}
}

func TestResolvePeer(t *testing.T) {
	peers := []PeerSnap{
		{OverlayIP: "100.64.0.2", Name: "Laptop", PublicKey: "abcdEFG="},
		{OverlayIP: "100.64.0.3", Name: "phone", PublicKey: "wxyz1234="},
	}
	for q, want := range map[string]string{"laptop": "100.64.0.2", "100.64.0.3": "100.64.0.3", "wxyz": "100.64.0.3"} {
		p, err := resolvePeer(peers, q)
		if err != nil || p.OverlayIP != want {
			t.Errorf("%s: %v %v", q, p, err)
		}
	}
	if _, err := resolvePeer(peers, "nope"); err == nil {
		t.Error("expected error")
	}
}
