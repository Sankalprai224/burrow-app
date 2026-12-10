package vpn

import (
	"net"
	"net/netip"
	"testing"

	"golang.zx2c4.com/wireguard/conn"
)

func TestForceRelayMovesDirectSends(t *testing.T) {
	a, b, _, kb := newUDPRelayPair(t)
	// Pretend b is known at a direct address.
	pub, priv := device(t)
	a.paths = newPathManager(pub, priv)
	addr := &net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 5000}
	a.paths.peers[kb] = &peerPath{candidates: map[netip.AddrPort]*candidate{unmap(addr.AddrPort()): {}}}

	pkt := []byte{4, 0, 0, 0, 1, 2, 3, 4}
	a.ForceRelay(true)
	if err := a.Send([][]byte{pkt}, &UDPEndpoint{Addr: addr}); err != nil {
		t.Fatal(err)
	}
	got, ep := recvOne(t, b)
	if _, ok := ep.(*RelayEndpoint); !ok || string(got) != string(pkt) {
		t.Fatalf("not relayed: %T", ep)
	}
	if forced, direct, relayed := a.RouteStats(); !forced || direct != 0 || relayed != int64(len(pkt)) {
		t.Fatalf("counters %v %d %d", forced, direct, relayed)
	}
	a.ForceRelay(false)
	_ = a.Send([][]byte{pkt}, conn.Endpoint(&UDPEndpoint{Addr: addr}))
	if _, direct, _ := a.RouteStats(); direct != int64(len(pkt)) {
		t.Fatalf("direct bytes %d", direct)
	}
}
