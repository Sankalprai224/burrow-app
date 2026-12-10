package udprelay

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"testing"
	"time"

	"burrow/internal/relaytoken"
)

func tokenServer(t *testing.T, legacyKey string) (*Server, *net.UDPAddr, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, err := NewServer("127.0.0.1:0", legacyKey)
	if err != nil {
		t.Fatal(err)
	}
	s.VerifyToken = func(tok []byte, now time.Time) ([32]byte, time.Time, error) {
		return relaytoken.Verify(pub, tok, now)
	}
	go s.Serve()
	t.Cleanup(s.Close)
	return s, s.Addr(), priv
}

// registerWithToken does HELLO -> CHALLENGE -> AUTH2 and returns the reply.
func (c *cli) registerWithToken(tok []byte) []byte {
	c.c.Write(append([]byte{TypeHello}, c.key[:]...))
	ch := c.read(time.Second)
	if len(ch) != 17 {
		c.t.Fatalf("no challenge: %x", ch)
	}
	m := append([]byte{TypeAuth2}, ch[1:]...)
	m = append(m, tok...)
	c.c.Write(m)
	return c.read(time.Second)
}

func TestTokenRegistration(t *testing.T) {
	_, addr, priv := tokenServer(t, "")
	c := newCli(t, addr, 10)
	tok := relaytoken.Mint(priv, c.key, time.Minute, time.Now())
	r := c.registerWithToken(tok)
	id := ID(c.key)
	if len(r) != 9 || r[0] != TypeOK || string(r[1:]) != string(id[:]) {
		t.Fatalf("token registration failed: %x", r)
	}
	// and it can carry data
	d := newCli(t, addr, 11)
	d.registerWithToken(relaytoken.Mint(priv, d.key, time.Minute, time.Now()))
	idD := ID(d.key)
	c.c.Write(append(append([]byte{TypeData}, idD[:]...), []byte("hi")...))
	if got := d.read(time.Second); len(got) < 9 || string(got[9:]) != "hi" {
		t.Fatalf("data not forwarded: %x", got)
	}
}

func TestExpiredTokenRejected(t *testing.T) {
	_, addr, priv := tokenServer(t, "")
	c := newCli(t, addr, 12)
	tok := relaytoken.Mint(priv, c.key, time.Minute, time.Now().Add(-time.Hour))
	if r := c.registerWithToken(tok); len(r) != 1 || r[0] != TypeErr {
		t.Fatalf("expired token must be rejected, got %x", r)
	}
}

func TestTokenForAnotherDeviceCannotHijack(t *testing.T) {
	s, addr, priv := tokenServer(t, "")
	victim := newCli(t, addr, 13)
	victim.registerWithToken(relaytoken.Mint(priv, victim.key, time.Minute, time.Now()))

	attacker := newCli(t, addr, 14)
	// attacker holds a valid token for ITS OWN key; the key it registers is the
	// one inside the token, so it can never take over the victim's slot
	attacker.registerWithToken(relaytoken.Mint(priv, attacker.key, time.Minute, time.Now()))
	s.mu.RLock()
	got := s.byID[ID(victim.key)]
	s.mu.RUnlock()
	if got == nil || got.addr.Port() != uint16(victim.c.LocalAddr().(*net.UDPAddr).Port) {
		t.Fatal("victim's registration was disturbed")
	}
	// a token minted by someone else's key must not work at all
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	forger := newCli(t, addr, 15)
	if r := forger.registerWithToken(relaytoken.Mint(otherPriv, forger.key, time.Minute, time.Now())); len(r) != 1 || r[0] != TypeErr {
		t.Fatalf("token signed by an unknown key accepted: %x", r)
	}
}

func TestTokenReplayFromOtherAddressRejected(t *testing.T) {
	_, addr, priv := tokenServer(t, "")
	victim := newCli(t, addr, 16)
	tok := relaytoken.Mint(priv, victim.key, time.Minute, time.Now())
	victim.c.Write(append([]byte{TypeHello}, victim.key[:]...))
	ch := victim.read(time.Second)
	captured := append(append([]byte{TypeAuth2}, ch[1:]...), tok...) // sniffed AUTH2

	attacker := newCli(t, addr, 17) // different source port
	attacker.c.Write(captured)
	if r := attacker.read(time.Second); len(r) != 1 || r[0] != TypeErr {
		t.Fatalf("replayed AUTH2 must be rejected (cookie is bound to the source address), got %x", r)
	}
}

func TestLegacyKeyDisabledWhenNotConfigured(t *testing.T) {
	_, addr, _ := tokenServer(t, "") // no legacy key
	c := newCli(t, addr, 18)
	c.auth = "anything"
	if r := c.register(); len(r) != 1 || r[0] != TypeErr {
		t.Fatalf("legacy registration must be refused when no legacy key is set, got %x", r)
	}
}

func TestRegistrationEndsWithToken(t *testing.T) {
	s, addr, priv := tokenServer(t, "")
	c := newCli(t, addr, 19)
	c.registerWithToken(relaytoken.Mint(priv, c.key, 2*time.Second, time.Now()))
	s.mu.RLock()
	p := s.byID[ID(c.key)]
	s.mu.RUnlock()
	p.exp.Store(time.Now().Add(-time.Second).UnixNano()) // pretend the token ran out
	c.c.Write([]byte{TypeKeepalive, 1, 2, 3, 4, 5, 6, 7, 8})
	if r := c.read(time.Second); len(r) != 1 || r[0] != TypeErr {
		t.Fatalf("an expired registration must be refused so the client re-authenticates, got %x", r)
	}
}

func TestControlPacketRateLimit(t *testing.T) {
	_, addr, _ := tokenServer(t, "")
	c := newCli(t, addr, 20)
	for i := 0; i < 200; i++ {
		c.c.Write(append([]byte{TypeHello}, c.key[:]...))
	}
	n := 0
	for c.read(300*time.Millisecond) != nil {
		n++
	}
	if n == 0 || n > ctrlPerSecPerIP+5 {
		t.Fatalf("answered %d of 200 HELLOs; limit is %d per second", n, ctrlPerSecPerIP)
	}
}
