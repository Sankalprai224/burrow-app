package main

import (
	"encoding/base64"
	"testing"
)

func TestEachAccountHasItsOwnKey(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("SUDO_USER", "")
	signIn := func(sub string) {
		payload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"` + sub + `"}`))
		if err := writeToken("h." + payload + ".s"); err != nil {
			t.Fatal(err)
		}
	}
	key := func() string {
		_, pub, err := generateOrLoadKeys()
		if err != nil {
			t.Fatal(err)
		}
		return pub.String()
	}
	old := key() // signed out: the single legacy file
	signIn("7")
	first := key()
	if first != old {
		t.Error("the existing key was not carried over")
	}
	signIn("9")
	second := key()
	if second == first {
		t.Error("two accounts share a key")
	}
	signIn("7")
	if key() != first {
		t.Error("switching back did not find the first key")
	}
	if err := setKeyAside(); err != nil || key() == first {
		t.Errorf("key not replaced: %v", err)
	}
	signIn("../../x")
	if keyPath() != legacyKeyPath() {
		t.Errorf("unsafe account id used: %s", keyPath())
	}
}
