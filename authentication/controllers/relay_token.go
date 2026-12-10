package controllers

import (
	"crypto/ed25519"
	"encoding/base64"
	"time"

	"burrow/internal/relaytoken"
)

// relayTokenTTL is how long an issued token is valid. Clients refresh it on every
// poll (30 s), so this only bounds how long a leaked token, or a removed device,
// keeps working.
const relayTokenTTL = 15 * time.Minute

var relaySigner ed25519.PrivateKey

// SetRelayTokenKey enables per-device relay tokens. Without it the control
// server issues none and relays fall back to the legacy shared key.
func SetRelayTokenKey(k ed25519.PrivateKey) { relaySigner = k }

// RelayTokenFor returns a token bound to one device's WireGuard public key
// (base64, as stored), or "" when tokens are disabled or the key is malformed.
// Callers MUST have verified the authenticated user owns that device.
func RelayTokenFor(pubKeyB64 string) string {
	if relaySigner == nil {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(pubKeyB64)
	if err != nil || len(raw) != 32 {
		return ""
	}
	var k [32]byte
	copy(k[:], raw)
	return relaytoken.Encode(relaytoken.Mint(relaySigner, k, relayTokenTTL, time.Now()))
}
