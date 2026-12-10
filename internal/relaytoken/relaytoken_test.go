package relaytoken

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"
)

func keys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func TestRoundTrip(t *testing.T) {
	pub, priv := keys(t)
	var k [32]byte
	k[0] = 7
	now := time.Now()
	tok := Mint(priv, k, 10*time.Minute, now)
	if len(tok) != Size {
		t.Fatalf("size %d", len(tok))
	}
	got, exp, err := Verify(pub, tok, now)
	if err != nil || got != k {
		t.Fatalf("verify: key=%x err=%v", got, err)
	}
	if d := exp.Sub(now); d < 9*time.Minute || d > 11*time.Minute {
		t.Fatalf("expiry %v", d)
	}
	dec, err := Decode(Encode(tok))
	if err != nil || string(dec) != string(tok) {
		t.Fatal("encode/decode round trip failed")
	}
}

func TestRejects(t *testing.T) {
	pub, priv := keys(t)
	otherPub, _ := keys(t)
	var k [32]byte
	now := time.Now()
	good := Mint(priv, k, time.Hour, now)

	if _, _, err := Verify(otherPub, good, now); err != ErrSig {
		t.Errorf("wrong verification key: %v", err)
	}
	for i := range good { // flip every single byte: nothing may verify
		bad := append([]byte(nil), good...)
		bad[i] ^= 1
		if _, _, err := Verify(pub, bad, now); err == nil {
			t.Fatalf("tampered byte %d accepted", i)
		}
	}
	if _, _, err := Verify(pub, good[:Size-1], now); err != ErrFormat {
		t.Errorf("short token: %v", err)
	}
	if _, _, err := Verify(pub, good, now.Add(2*time.Hour)); err != ErrExpired {
		t.Errorf("expired token: %v", err)
	}
	long := Mint(priv, k, 72*time.Hour, now)
	if _, _, err := Verify(pub, long, now); err != ErrTooLong {
		t.Errorf("over-long token: %v", err)
	}
	if _, err := Decode("not base64 !!"); err == nil {
		t.Error("garbage decoded")
	}
}

func TestTokenIsBoundToItsKey(t *testing.T) {
	pub, priv := keys(t)
	var a, b [32]byte
	a[0], b[0] = 1, 2
	tok := Mint(priv, a, time.Hour, time.Now())
	got, _, _ := Verify(pub, tok, time.Now())
	if got == b || got != a {
		t.Fatal("token must identify exactly the device it was minted for")
	}
	copy(tok[1:33], b[:]) // try to retarget the token to another device
	if _, _, err := Verify(pub, tok, time.Now()); err == nil {
		t.Fatal("retargeted token accepted")
	}
}

func TestKeyParsing(t *testing.T) {
	priv, pub, err := GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	sk, err := ParsePrivateSeed(priv)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ParsePublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	var k [32]byte
	if _, _, err := Verify(pk, Mint(sk, k, time.Minute, time.Now()), time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePrivateSeed("short"); err == nil {
		t.Error("bad seed accepted")
	}
}
