package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"burrow/internal/relaytoken"
)

type rig struct {
	t    *testing.T
	srv  *httptest.Server
	priv ed25519.PrivateKey
	cfg  *relayConfig
}

func newRig(t *testing.T, legacy string) *rig {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	cfg := newRelayConfig()
	cfg.tokenPub = pub
	cfg.legacyKey = legacy
	srv := httptest.NewServer(cfg.wsHandler())
	t.Cleanup(srv.Close)
	return &rig{t, srv, priv, cfg}
}

func (r *rig) token(key [32]byte, ttl time.Duration) string {
	return relaytoken.Encode(relaytoken.Mint(r.priv, key, ttl, time.Now()))
}

func (r *rig) dial(query string, bearer string) (*websocket.Conn, *http.Response, error) {
	h := http.Header{}
	if bearer != "" {
		h.Set("Authorization", "Bearer "+bearer)
	}
	u := "ws" + strings.TrimPrefix(r.srv.URL, "http") + "/derp" + query
	return websocket.DefaultDialer.Dial(u, h)
}

func key(b byte) (k [32]byte) { k[0] = b; return }

func TestNoCredentialRejected(t *testing.T) {
	r := newRig(t, "")
	_, resp, err := r.dial("", "")
	if err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("want 401, got resp=%v err=%v", resp, err)
	}
}

func TestLegacyKeyOnlyWhenEnabled(t *testing.T) {
	off := newRig(t, "")
	if _, resp, err := off.dial("?auth=oldkey", ""); err == nil || resp.StatusCode != 401 {
		t.Fatalf("legacy key must be refused when disabled: %v", err)
	}
	on := newRig(t, "oldkey")
	c, _, err := on.dial("?auth=oldkey", "")
	if err != nil {
		t.Fatalf("legacy key should work during migration: %v", err)
	}
	c.Close()
	if _, resp, err := on.dial("?auth=wrong", ""); err == nil || resp.StatusCode != 401 {
		t.Fatalf("wrong legacy key accepted: %v", err)
	}
}

func TestTokenSignedByStrangerRejected(t *testing.T) {
	r := newRig(t, "oldkey")
	_, strangerPriv, _ := ed25519.GenerateKey(rand.Reader)
	bad := relaytoken.Encode(relaytoken.Mint(strangerPriv, key(1), time.Minute, time.Now()))
	if _, resp, err := r.dial("", bad); err == nil || resp.StatusCode != 401 {
		t.Fatalf("forged token accepted: %v", err)
	}
	// a presented-but-invalid token must NOT fall back to the legacy key
	if _, resp, err := r.dial("?auth=oldkey", bad); err == nil || resp.StatusCode != 401 {
		t.Fatalf("invalid token fell back to legacy key: %v", err)
	}
}

func TestExpiredTokenRejected(t *testing.T) {
	r := newRig(t, "")
	old := relaytoken.Encode(relaytoken.Mint(r.priv, key(2), time.Minute, time.Now().Add(-time.Hour)))
	if _, resp, err := r.dial("", old); err == nil || resp.StatusCode != 401 {
		t.Fatalf("expired token accepted: %v", err)
	}
}

func TestTokenOnlyRegistersItsOwnKey(t *testing.T) {
	r := newRig(t, "")
	a := key(0xA1)
	c, _, err := r.dial("", r.token(a, time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	victim := key(0xB2) // token is for A, but the client tries to claim B
	c.WriteMessage(websocket.BinaryMessage, victim[:])
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := c.ReadMessage(); err == nil {
		t.Fatal("connection should have been closed")
	}
	mutex.RLock()
	_, hijacked := clients[string(victim[:])]
	mutex.RUnlock()
	if hijacked {
		t.Fatal("a token for one device registered another device's key")
	}
}

func TestTokenClientsExchangePackets(t *testing.T) {
	r := newRig(t, "")
	a, b := key(0xC1), key(0xC2)
	ca, _, err := r.dial("", r.token(a, time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	defer ca.Close()
	cb, _, err := r.dial("", r.token(b, time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	defer cb.Close()
	ca.WriteMessage(websocket.BinaryMessage, a[:])
	cb.WriteMessage(websocket.BinaryMessage, b[:])
	time.Sleep(200 * time.Millisecond)

	ca.WriteMessage(websocket.BinaryMessage, append(append([]byte{}, b[:]...), []byte("payload")...))
	cb.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, m, err := cb.ReadMessage()
	if err != nil || len(m) != 32+7 || string(m[:32]) != string(a[:]) || string(m[32:]) != "payload" {
		t.Fatalf("B got %q err=%v", m, err)
	}
}

func TestOversizedMessageClosesConnection(t *testing.T) {
	r := newRig(t, "")
	k := key(0xD1)
	c, _, err := r.dial("", r.token(k, time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.WriteMessage(websocket.BinaryMessage, k[:])
	time.Sleep(100 * time.Millisecond)
	c.WriteMessage(websocket.BinaryMessage, make([]byte, 64*1024)) // far over the limit
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := c.ReadMessage(); err == nil {
		t.Fatal("oversized frame should close the connection")
	}
}

func TestSilentClientDroppedAfterRegisterDeadline(t *testing.T) {
	old := registerDeadline
	registerDeadline = 300 * time.Millisecond
	defer func() { registerDeadline = old }()
	r := newRig(t, "")
	c, _, err := r.dial("", r.token(key(0xE1), time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, _, err := c.ReadMessage(); err == nil {
		t.Fatal("a client that never registers must be dropped")
	}
}

func TestPerIPConnectionLimit(t *testing.T) {
	r := newRig(t, "")
	var open []*websocket.Conn
	defer func() {
		for _, c := range open {
			c.Close()
		}
	}()
	for i := 0; i < maxConnsPerIP; i++ {
		c, _, err := r.dial("", r.token(key(byte(i)), time.Minute))
		if err != nil {
			t.Fatalf("connection %d refused too early: %v", i, err)
		}
		open = append(open, c)
	}
	_, resp, err := r.dial("", r.token(key(0xFF), time.Minute))
	if err == nil || resp == nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("connection beyond the per-IP limit must be refused, got resp=%v err=%v", resp, err)
	}
}
