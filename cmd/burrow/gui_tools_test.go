package main

import (
	"context"
	"net"
	"testing"
	"time"

	"burrow/internal/bwest"
)

func connectedGUI(peers ...PeerSnap) *guiServer {
	return &guiServer{snapshot: func() (RuntimeSnapshot, bool) { return RuntimeSnapshot{Peers: peers}, true }}
}

func TestActionTargetRejectsUnsafeValues(t *testing.T) {
	g := connectedGUI(PeerSnap{OverlayIP: "100.64.0.2/32"})
	if ip, login, err := g.actionTarget("100.64.0.2", "me"); err != nil || ip != "100.64.0.2" || login != "me@100.64.0.2" {
		t.Fatalf("got %q %q %v", ip, login, err)
	}
	for _, user := range []string{"-oProxyCommand=x", "a b", "a&calc", "a;rm", "a@b", "$(x)"} {
		if _, _, err := g.actionTarget("100.64.0.2", user); err == nil {
			t.Errorf("accepted user %q", user)
		}
	}
	for _, peer := range []string{"8.8.8.8", "-v", "100.64.0.2 & calc", ""} {
		if _, _, err := g.actionTarget(peer, ""); err == nil {
			t.Errorf("accepted peer %q", peer)
		}
	}
}

func TestSpeedResponderAnswersOnlyAllowedAddresses(t *testing.T) {
	for _, allowed := range []bool{false, true} {
		server, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			_ = bwest.Serve(ctx, ownPeersOnly{server, func(string) bool { return allowed }})
			close(done)
		}()
		client, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		_, err = bwest.Ping(ctx, client, server.LocalAddr(), 500*time.Millisecond)
		if (err == nil) != allowed {
			t.Errorf("allowed=%v: ping error = %v", allowed, err)
		}
		cancel()
		server.Close()
		client.Close()
		<-done
	}
}

func TestSpeedTestRunsAgainstResponder(t *testing.T) {
	server, err := net.ListenPacket("udp4", "127.0.0.1:5202")
	if err != nil {
		t.Skip("port 5202 busy:", err)
	}
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = bwest.Serve(ctx, server) }()

	var st speedTest
	if err := st.start("127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if err := st.start("127.0.0.1"); err == nil {
		t.Error("a second test started while one was running")
	}
	for deadline := time.Now().Add(80 * time.Second); st.state().Running; time.Sleep(200 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("test did not finish")
		}
	}
	if s := st.state(); s.Error != "" || s.Capacity <= 0 || len(s.Steps) == 0 {
		t.Fatalf("bad result: %+v", s)
	}
}
