package vpn

import (
	"bytes"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// wireguard-go calls Bind.Close() and then Bind.Open() when the device comes up
// (BindUpdate). The relay writer and reader must survive that cycle, otherwise
// every packet queued for the relay is silently dropped.
func TestRelaySendSurvivesBindCloseOpen(t *testing.T) {
	got := make(chan []byte, 8)
	up := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			_, m, err := c.ReadMessage()
			if err != nil {
				return
			}
			got <- m
		}
	}))
	defer srv.Close()

	var self [32]byte
	self[0] = 0xAA
	b, err := NewHybridBind(0, "ws"+strings.TrimPrefix(srv.URL, "http"), hex.EncodeToString(self[:]))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Shutdown()

	// first message is the registration (our 32-byte public key)
	select {
	case m := <-got:
		if !bytes.Equal(m, self[:]) {
			t.Fatalf("unexpected registration frame: %x", m)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no registration frame")
	}

	// what wireguard-go does on Up()
	_ = b.Close()
	if _, _, err := b.Open(0); err != nil {
		t.Fatal(err)
	}

	var peer [32]byte
	peer[0] = 0xBB
	if err := b.Send([][]byte{[]byte("hello")}, &RelayEndpoint{Key: peer}); err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-got:
		want := append(peer[:], []byte("hello")...)
		if !bytes.Equal(m, want) {
			t.Fatalf("relay frame = %x, want %x", m, want)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("relay frame never reached the server after Close()/Open(): relay writer is dead")
	}
}

func TestIsControlPacket(t *testing.T) {
	cases := []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"handshake init", append([]byte{1}, make([]byte, 147)...), true},
		{"handshake response", append([]byte{2}, make([]byte, 91)...), true},
		{"cookie", append([]byte{3}, make([]byte, 63)...), true},
		{"keepalive (empty transport)", append([]byte{4}, make([]byte, 31)...), true},
		{"data", append([]byte{4}, make([]byte, 1199)...), false},
		{"empty", nil, false},
	}
	for _, c := range cases {
		if got := isControlPacket(c.pkt); got != c.want {
			t.Errorf("%s: isControlPacket=%v want %v", c.name, got, c.want)
		}
	}
}

// Control frames must still get through while the data queue is saturated.
func TestControlFrameNotStarvedByData(t *testing.T) {
	got := make(chan []byte, 4096)
	up := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			_, m, err := c.ReadMessage()
			if err != nil {
				return
			}
			got <- m
		}
	}))
	defer srv.Close()

	var self [32]byte
	self[0] = 0xAA
	b, err := NewHybridBind(0, "ws"+strings.TrimPrefix(srv.URL, "http"), hex.EncodeToString(self[:]))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Shutdown()
	_ = b.Close()
	_, _, _ = b.Open(0)
	<-got // registration

	var peer [32]byte
	peer[0] = 0xBB
	ep := &RelayEndpoint{Key: peer}
	data := make([]byte, 1200)
	data[0] = 4
	for i := 0; i < 2000; i++ { // far more than the data queue holds
		_ = b.Send([][]byte{data}, ep)
	}
	hs := make([]byte, 148)
	hs[0] = 1
	_ = b.Send([][]byte{hs}, ep)

	deadline := time.After(3 * time.Second)
	for {
		select {
		case m := <-got:
			if len(m) == 32+148 && m[32] == 1 {
				return
			}
		case <-deadline:
			t.Fatal("handshake frame never delivered while data queue was saturated")
		}
	}
}
