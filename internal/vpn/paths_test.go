package vpn

import (
	"crypto/rand"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
)

// simNet joins two path managers. allow decides which datagrams get through.
type simNet struct {
	now   time.Time
	a, b  *pathManager
	addrA netip.AddrPort
	addrB netip.AddrPort
	allow func(from, to netip.AddrPort) bool
	delay map[netip.AddrPort]time.Duration
	queue []func()
}

func device(t *testing.T) (pub, priv [32]byte) {
	t.Helper()
	if _, err := rand.Read(priv[:]); err != nil {
		t.Fatal(err)
	}
	p, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return [32]byte(p), priv
}

func newSim(t *testing.T) *simNet {
	s := &simNet{now: time.Unix(1000, 0), allow: func(_, _ netip.AddrPort) bool { return true },
		addrA: netip.MustParseAddrPort("203.0.113.1:51820"), addrB: netip.MustParseAddrPort("[2001:db8::2]:51820")}
	pa, sa := device(t)
	pb, sb := device(t)
	s.a, s.b = newPathManager(pa, sa), newPathManager(pb, sb)
	wire := func(m *pathManager, from netip.AddrPort, other *pathManager, to netip.AddrPort) {
		m.now = func() time.Time { return s.now }
		m.own = func() []netip.AddrPort { return []netip.AddrPort{from} }
		m.sendRelay = func(_ [32]byte, p []byte) { s.queue = append(s.queue, func() { other.Handle(p, netip.AddrPort{}) }) }
		m.sendUDP = func(dst netip.AddrPort, p []byte) {
			if s.allow(from, dst) && dst == to {
				s.queue = append(s.queue, func() { other.Handle(p, from) })
			}
		}
	}
	wire(s.a, s.addrA, s.b, s.addrB)
	wire(s.b, s.addrB, s.a, s.addrA)
	return s
}

// meet tells each side about the other, advertising the given addresses.
func (s *simNet) meet(addrsOfB, addrsOfA []netip.AddrPort) {
	s.a.SetPeers(map[[32]byte][]netip.AddrPort{s.b.self: addrsOfB})
	s.b.SetPeers(map[[32]byte][]netip.AddrPort{s.a.self: addrsOfA})
}

func (s *simNet) run(d time.Duration) {
	for end := s.now.Add(d); s.now.Before(end); s.now = s.now.Add(200 * time.Millisecond) {
		s.a.Tick()
		s.b.Tick()
		for len(s.queue) > 0 {
			f := s.queue[0]
			s.queue = s.queue[1:]
			f()
		}
	}
}

func (s *simNet) direct() (bool, bool) {
	_, _, a := s.a.Direct(s.b.self)
	_, _, b := s.b.Direct(s.a.self)
	return a, b
}

func TestPathsConnectLoseAndRecover(t *testing.T) {
	s := newSim(t)
	s.meet([]netip.AddrPort{s.addrB}, []netip.AddrPort{s.addrA})
	s.run(2 * time.Second)
	if a, b := s.direct(); !a || !b {
		t.Fatalf("not direct: %v %v", a, b)
	}
	if got, _, _ := s.a.Direct(s.b.self); got != s.addrB {
		t.Fatalf("IPv6 path not used: %v", got)
	}
	s.allow = func(_, _ netip.AddrPort) bool { return false }
	s.run(15 * time.Second)
	if a, b := s.direct(); a || b {
		t.Fatal("dead path still reported direct")
	}
	s.allow = func(_, _ netip.AddrPort) bool { return true }
	s.run(10 * time.Second)
	if a, b := s.direct(); !a || !b {
		t.Fatal("did not move back to a direct path")
	}
}

// Each NAT lets a packet in only after the inside has sent to that address.
func TestPathsPunchWhenBothSidesFire(t *testing.T) {
	s := newSim(t)
	opened := map[[2]netip.AddrPort]bool{}
	s.allow = func(from, to netip.AddrPort) bool {
		opened[[2]netip.AddrPort{from, to}] = true
		return opened[[2]netip.AddrPort{to, from}]
	}
	// B has no address for A from the server: it learns it from the callme.
	s.meet([]netip.AddrPort{s.addrB}, nil)
	s.run(8 * time.Second)
	if a, b := s.direct(); !a || !b {
		t.Fatalf("hole not punched: %v %v", a, b)
	}
}

func TestPathsOneWayIsNotDirect(t *testing.T) {
	s := newSim(t)
	s.allow = func(from, _ netip.AddrPort) bool { return from == s.addrA }
	s.meet([]netip.AddrPort{s.addrB}, []netip.AddrPort{s.addrA})
	s.run(20 * time.Second)
	if a, b := s.direct(); a || b {
		t.Fatalf("one-way link accepted: %v %v", a, b)
	}
}

func TestPathsRejectForgedAndReflected(t *testing.T) {
	s := newSim(t)
	s.meet([]netip.AddrPort{s.addrB}, []netip.AddrPort{s.addrA})
	evil := netip.MustParseAddrPort("198.51.100.9:4000")
	var sent []netip.AddrPort
	s.a.sendUDP = func(to netip.AddrPort, _ []byte) { sent = append(sent, to) }
	var captured []byte
	s.a.sendRelay = func(_ [32]byte, p []byte) { captured = p }
	s.a.Tick() // a signed message from A to B

	forged := append([]byte(nil), captured...)
	forged[len(forged)-1] ^= 1
	sent = nil
	s.b.sendUDP = func(netip.AddrPort, []byte) { t.Error("answered a forged message") }
	s.b.sendRelay = func([32]byte, []byte) { t.Error("answered a forged message") }
	s.b.Handle(forged, evil)

	s.a.Handle(captured, evil) // A's own message sent back to it
	if len(sent) != 0 {
		t.Errorf("reacted to a reflected message: %v", sent)
	}
}
