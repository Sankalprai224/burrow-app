package udprelay

import (
	"bytes"
	"net"
	"testing"
	"time"
)

const testKey = "test-relay-key"

func startServer(t *testing.T) (*Server, *net.UDPAddr) {
	t.Helper()
	s, err := NewServer("127.0.0.1:0", testKey)
	if err != nil {
		t.Fatal(err)
	}
	go s.Serve()
	t.Cleanup(s.Close)
	return s, s.Addr()
}

type cli struct {
	t    *testing.T
	c    *net.UDPConn
	key  [32]byte
	srv  *net.UDPAddr
	auth string
}

func newCli(t *testing.T, srv *net.UDPAddr, b byte) *cli {
	c, err := net.DialUDP("udp", nil, srv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	k := [32]byte{}
	k[0] = b
	return &cli{t: t, c: c, key: k, srv: srv, auth: testKey}
}

func (c *cli) read(d time.Duration) []byte {
	buf := make([]byte, 2048)
	c.c.SetReadDeadline(time.Now().Add(d))
	n, err := c.c.Read(buf)
	if err != nil {
		return nil
	}
	return buf[:n]
}

func (c *cli) register() []byte {
	c.c.Write(append([]byte{TypeHello}, c.key[:]...))
	ch := c.read(time.Second)
	if len(ch) != 17 || ch[0] != TypeChallenge {
		c.t.Fatalf("bad challenge: %x", ch)
	}
	cookie := ch[1:]
	m := []byte{TypeAuth}
	m = append(m, c.key[:]...)
	m = append(m, cookie...)
	m = append(m, MAC([]byte(c.auth), c.key, cookie)...)
	c.c.Write(m)
	return c.read(time.Second)
}

func TestRegisterAndForward(t *testing.T) {
	_, addr := startServer(t)
	a, b := newCli(t, addr, 1), newCli(t, addr, 2)
	for _, c := range []*cli{a, b} {
		r := c.register()
		id := ID(c.key)
		if len(r) != 9 || r[0] != TypeOK || !bytes.Equal(r[1:], id[:]) {
			t.Fatalf("registration failed: %x", r)
		}
	}
	idB, idA := ID(b.key), ID(a.key)
	a.c.Write(append(append([]byte{TypeData}, idB[:]...), []byte("hello-b")...))
	got := b.read(time.Second)
	want := append(append([]byte{TypeData}, idA[:]...), []byte("hello-b")...)
	if !bytes.Equal(got, want) {
		t.Fatalf("B got %x want %x (header must name the SENDER)", got, want)
	}
	b.c.Write(append(append([]byte{TypeData}, idA[:]...), []byte("hello-a")...))
	if got := a.read(time.Second); !bytes.Equal(got[9:], []byte("hello-a")) {
		t.Fatalf("A got %x", got)
	}
}

func TestWrongAuthKeyRejected(t *testing.T) {
	_, addr := startServer(t)
	c := newCli(t, addr, 3)
	c.auth = "wrong"
	if r := c.register(); len(r) != 1 || r[0] != TypeErr {
		t.Fatalf("expected ERR, got %x", r)
	}
	id := ID(c.key)
	c.c.Write(append([]byte{TypeData}, append(id[:], 'x')...))
	if r := c.read(time.Second); len(r) != 1 || r[0] != TypeErr {
		t.Fatalf("unregistered sender must get ERR, got %x", r)
	}
}

func TestReplayedAuthFromOtherAddressRejected(t *testing.T) {
	_, addr := startServer(t)
	victim := newCli(t, addr, 4)
	victim.c.Write(append([]byte{TypeHello}, victim.key[:]...))
	ch := victim.read(time.Second)
	cookie := ch[1:]
	auth := append([]byte{TypeAuth}, victim.key[:]...)
	auth = append(auth, cookie...)
	auth = append(auth, MAC([]byte(testKey), victim.key, cookie)...)

	attacker := newCli(t, addr, 5) // different source port
	attacker.c.Write(auth)         // captured AUTH replayed from another address
	if r := attacker.read(time.Second); len(r) != 1 || r[0] != TypeErr {
		t.Fatalf("replayed AUTH must be rejected (cookie is bound to the source address), got %x", r)
	}
}

func TestKeepaliveEcho(t *testing.T) {
	_, addr := startServer(t)
	c := newCli(t, addr, 6)
	c.register()
	ka := []byte{TypeKeepalive, 1, 2, 3, 4, 5, 6, 7, 8}
	c.c.Write(ka)
	if got := c.read(time.Second); !bytes.Equal(got, ka) {
		t.Fatalf("keepalive echo = %x", got)
	}
}

func TestBridgeToWebSocketAndBack(t *testing.T) {
	s, addr := startServer(t)
	a := newCli(t, addr, 7)
	a.register()

	var wsKey [32]byte
	wsKey[0] = 0x99
	wsID := ID(wsKey)
	gotWS := make(chan []byte, 1)
	s.ToWS = func(dstID [8]byte, srcKey [32]byte, payload []byte) bool {
		if dstID != wsID {
			return false
		}
		gotWS <- append(srcKey[:], payload...)
		return true
	}
	a.c.Write(append(append([]byte{TypeData}, wsID[:]...), []byte("to-ws")...))
	select {
	case m := <-gotWS:
		if !bytes.Equal(m[:32], a.key[:]) || string(m[32:]) != "to-ws" {
			t.Fatalf("bridge payload wrong: %x", m)
		}
	case <-time.After(time.Second):
		t.Fatal("UDP -> WS bridge did not fire")
	}
	if !s.DeliverFromWS(a.key, wsKey, []byte("from-ws")) {
		t.Fatal("DeliverFromWS reported unknown peer")
	}
	got := a.read(time.Second)
	if len(got) < 9 || got[0] != TypeData || !bytes.Equal(got[1:9], wsID[:]) || string(got[9:]) != "from-ws" {
		t.Fatalf("A got %x", got)
	}
	var unknown [32]byte
	unknown[0] = 0xEE
	if s.DeliverFromWS(unknown, wsKey, []byte("x")) {
		t.Fatal("DeliverFromWS must report false for an unregistered key")
	}
}
