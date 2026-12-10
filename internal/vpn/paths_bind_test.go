package vpn

import (
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"burrow/internal/udprelay"
)

// Two real binds, real sockets and a real UDP relay. Neither is told the
// other's address by "the server": it arrives only in the callme sent through
// the relay.
func TestBindsFindDirectPathThroughCallMe(t *testing.T) {
	srv, err := udprelay.NewServer("127.0.0.1:0", "testkey")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve()
	t.Cleanup(srv.Close)
	url := fmt.Sprintf("ws://127.0.0.1:%d/derp?auth=testkey", srv.Addr().Port)

	var lan []netip.Addr // loopback is never offered, so use real interfaces
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok && usable(netip.AddrPortFrom(ip.Unmap(), 1)) && !ip.Unmap().IsLoopback() {
				lan = append(lan, ip.Unmap())
			}
		}
	}
	if len(lan) == 0 {
		t.Skip("no network interface")
	}

	for _, family := range []string{"IPv4", "IPv6"} {
		var ip netip.Addr
		for _, a := range lan {
			if a.Is4() == (family == "IPv4") {
				ip = a
				break
			}
		}
		if !ip.IsValid() {
			t.Logf("no %s address, not tested", family)
			continue
		}
		t.Run(family, func(t *testing.T) {
			pa, sa := device(t)
			pb, sb := device(t)
			a, err := NewHybridBind(0, url, hex.EncodeToString(pa[:]), WithPrivateKey(sa))
			if err != nil {
				t.Fatal(err)
			}
			b, err := NewHybridBind(0, url, hex.EncodeToString(pb[:]), WithPrivateKey(sb))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { a.Shutdown(); b.Shutdown() })
			own := func(x *HybridBind) netip.AddrPort {
				return netip.AddrPortFrom(ip, uint16(x.udpConn.LocalAddr().(*net.UDPAddr).Port))
			}
			for _, x := range []*HybridBind{a, b} {
				x.AddRelayPeer(pa)
				x.AddRelayPeer(pb)
				x.SetOwnAddrs([]netip.AddrPort{own(x)})
			}
			a.SetPeerCandidates(map[[32]byte][]netip.AddrPort{pb: nil})
			b.SetPeerCandidates(map[[32]byte][]netip.AddrPort{pa: nil})

			for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(100 * time.Millisecond) {
				ga, okA := a.DirectPath(pb)
				gb, okB := b.DirectPath(pa)
				if okA && okB {
					if ga != own(b) || gb != own(a) {
						t.Fatalf("wrong paths: %v %v", ga, gb)
					}
					return
				}
				if time.Now().After(deadline) {
					t.Fatalf("no direct path: %v %v (relay up %v %v)", okA, okB, a.udpRelayUp(), b.udpRelayUp())
				}
			}
		})
	}
}
