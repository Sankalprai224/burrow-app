package vpn

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"burrow/internal/relaytoken"
	"burrow/internal/udprelay"
)

// With tokens, the URL carries no secret at all: the UDP relay only needs a
// token bound to the client's own key.
func TestUDPRelayWithPerDeviceTokens(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	srv, err := udprelay.NewServer("127.0.0.1:0", "") // legacy shared key OFF
	if err != nil {
		t.Fatal(err)
	}
	srv.VerifyToken = func(tok []byte, now time.Time) ([32]byte, time.Time, error) {
		return relaytoken.Verify(pub, tok, now)
	}
	go srv.Serve()
	t.Cleanup(srv.Close)
	url := fmt.Sprintf("ws://127.0.0.1:%d/derp", srv.Addr().Port) // no ?auth= anywhere

	var ka, kb [32]byte
	ka[0], kb[0] = 0x31, 0x32
	tok := func(k [32]byte) string { return relaytoken.Encode(relaytoken.Mint(priv, k, time.Minute, time.Now())) }
	a, err := NewHybridBind(0, url, hex.EncodeToString(ka[:]), WithRelayToken(tok(ka)))
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewHybridBind(0, url, hex.EncodeToString(kb[:]), WithRelayToken(tok(kb)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Shutdown(); b.Shutdown() })
	for _, x := range []*HybridBind{a, b} {
		x.AddRelayPeer(ka)
		x.AddRelayPeer(kb)
	}
	deadline := time.Now().Add(5 * time.Second)
	for !(a.udpRelayUp() && b.udpRelayUp()) {
		if time.Now().After(deadline) {
			t.Fatal("token registration never completed")
		}
		time.Sleep(50 * time.Millisecond)
	}
	_ = a.Send([][]byte{[]byte("\x04hi")}, &RelayEndpoint{Key: kb})
	if got, _ := recvOne(t, b); string(got) != "\x04hi" {
		t.Fatalf("got %q", got)
	}
}

// A client with no token and no shared key must NOT be able to register.
func TestUDPRelayRefusesClientWithoutCredentials(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	srv, _ := udprelay.NewServer("127.0.0.1:0", "")
	srv.VerifyToken = func(tok []byte, now time.Time) ([32]byte, time.Time, error) {
		return relaytoken.Verify(pub, tok, now)
	}
	go srv.Serve()
	t.Cleanup(srv.Close)
	var k [32]byte
	k[0] = 0x41
	b, err := NewHybridBind(0, fmt.Sprintf("ws://127.0.0.1:%d/derp", srv.Addr().Port), hex.EncodeToString(k[:]))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Shutdown()
	time.Sleep(2500 * time.Millisecond)
	if b.udpRelayUp() {
		t.Fatal("registered without any credential")
	}
}

func TestWebSocketSendsBearerTokenAndRefreshes(t *testing.T) {
	seen := make(chan string, 4)
	up := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Get("Authorization")
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			if _, _, err := c.ReadMessage(); err != nil {
				return
			}
		}
	}))
	defer srv.Close()
	var k [32]byte
	k[0] = 0x51
	url := "ws" + strings.TrimPrefix(srv.URL, "http") + "/derp"
	b, err := NewHybridBind(0, url, hex.EncodeToString(k[:]), WithRelayToken("first-token"))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Shutdown()
	if got := <-seen; got != "Bearer first-token" {
		t.Fatalf("first connect sent %q", got)
	}
	// a refreshed token must be used on the next reconnect
	b.SetRelayToken("second-token")
	b.wsLock.Lock()
	b.wsConn.Close()
	b.wsLock.Unlock()
	select {
	case got := <-seen:
		if got != "Bearer second-token" {
			t.Fatalf("reconnect sent %q, want the refreshed token", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("client did not reconnect")
	}
}
