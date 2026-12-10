package controllers

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"
	"time"

	"burrow/internal/relaytoken"
)

func TestRelayTokenFor(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	var dev [32]byte
	dev[0] = 9
	b64 := base64.StdEncoding.EncodeToString(dev[:])

	SetRelayTokenKey(nil)
	if RelayTokenFor(b64) != "" {
		t.Fatal("no token may be issued when no signing key is configured")
	}
	SetRelayTokenKey(priv)
	defer SetRelayTokenKey(nil)

	tok, err := relaytoken.Decode(RelayTokenFor(b64))
	if err != nil {
		t.Fatal(err)
	}
	key, exp, err := relaytoken.Verify(pub, tok, time.Now())
	if err != nil || key != dev {
		t.Fatalf("token not bound to the device: key=%x err=%v", key, err)
	}
	if exp.Sub(time.Now()) > relayTokenTTL+time.Minute {
		t.Fatalf("token lives longer than the intended %v", relayTokenTTL)
	}
	for _, bad := range []string{"", "not base64!", base64.StdEncoding.EncodeToString([]byte("short"))} {
		if RelayTokenFor(bad) != "" {
			t.Fatalf("token issued for malformed key %q", bad)
		}
	}
}
