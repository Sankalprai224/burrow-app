package vpn

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"burrow/internal/udprelay"
)

func newUDPRelayPair(t *testing.T) (a, b *HybridBind, ka, kb [32]byte) {
	t.Helper()
	srv, err := udprelay.NewServer("127.0.0.1:0", "testkey")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve()
	t.Cleanup(srv.Close)
	// no WebSocket server listens here, so the WS relay stays down; the UDP
	// relay derives host and port from this same URL.
	url := fmt.Sprintf("ws://127.0.0.1:%d/derp?auth=testkey", srv.Addr().Port)

	ka[0], kb[0] = 0xA1, 0xB2
	a, err = NewHybridBind(0, url, hex.EncodeToString(ka[:]))
	if err != nil {
		t.Fatal(err)
	}
	b, err = NewHybridBind(0, url, hex.EncodeToString(kb[:]))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Shutdown(); b.Shutdown() })
	for _, x := range []*HybridBind{a, b} { // what wireguard-go does on Up()
		_ = x.Close()
		_, _, _ = x.Open(0)
		x.AddRelayPeer(ka)
		x.AddRelayPeer(kb)
	}
	deadline := time.Now().Add(5 * time.Second)
	for !(a.udpRelayUp() && b.udpRelayUp()) {
		if time.Now().After(deadline) {
			t.Fatal("clients never registered with the UDP relay")
		}
		time.Sleep(50 * time.Millisecond)
	}
	return
}

func recvOne(t *testing.T, b *HybridBind) ([]byte, conn.Endpoint) {
	t.Helper()
	type r struct {
		d  []byte
		ep conn.Endpoint
	}
	ch := make(chan r, 1)
	go func() {
		pk, sz, eps := [][]byte{make([]byte, 2048)}, []int{0}, make([]conn.Endpoint, 1)
		if n, err := b.Receive(pk, sz, eps); err == nil && n == 1 {
			ch <- r{append([]byte(nil), pk[0][:sz[0]]...), eps[0]}
		}
	}()
	select {
	case x := <-ch:
		return x.d, x.ep
	case <-time.After(3 * time.Second):
		t.Fatal("no packet received")
		return nil, nil
	}
}

func TestUDPRelayEndToEnd(t *testing.T) {
	a, b, ka, kb := newUDPRelayPair(t)
	if a.RelayMode() != "UDP Relay" || !a.RelayConnected() {
		t.Fatalf("mode=%s connected=%v", a.RelayMode(), a.RelayConnected())
	}
	payload := bytes.Repeat([]byte{4}, 1452) // largest WireGuard datagram at MTU 1420
	if err := a.Send([][]byte{payload}, &RelayEndpoint{Key: kb}); err != nil {
		t.Fatal(err)
	}
	got, ep := recvOne(t, b)
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload corrupted: len %d", len(got))
	}
	if re, ok := ep.(*RelayEndpoint); !ok || re.Key != ka {
		t.Fatalf("endpoint should identify the sender, got %#v", ep)
	}
	// and back
	if err := b.Send([][]byte{[]byte("\x04reply")}, &RelayEndpoint{Key: ka}); err != nil {
		t.Fatal(err)
	}
	if got, _ := recvOne(t, a); string(got) != "\x04reply" {
		t.Fatalf("reply = %q", got)
	}
}

func TestUDPRelayCanBeDisabled(t *testing.T) {
	t.Setenv("BURROW_UDP_RELAY", "0")
	var k [32]byte
	k[0] = 1
	b, err := NewHybridBind(0, "ws://127.0.0.1:1/derp?auth=x", hex.EncodeToString(k[:]))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Shutdown()
	if b.ur != nil || b.RelayMode() != "WebSocket Relay" {
		t.Fatalf("UDP relay should be off: ur=%v mode=%s", b.ur, b.RelayMode())
	}
}

func TestUDPRelayDropsUnknownSender(t *testing.T) {
	a, b, _, kb := newUDPRelayPair(t)
	b.ur.peersMu.Lock()
	b.ur.peers = map[[8]byte][32]byte{} // B no longer knows A's id
	b.ur.peersMu.Unlock()
	_ = a.Send([][]byte{[]byte("\x04x")}, &RelayEndpoint{Key: kb})
	select {
	case p := <-b.rxChan:
		t.Fatalf("packet from unknown sender must be dropped, got %x", p.Data)
	case <-time.After(500 * time.Millisecond):
	}
}
