// Package relaytoken issues and verifies the per-device tokens that authorize a
// client to use the relay.
//
// The control server (which knows which user owns which device) signs a token
// bound to ONE WireGuard public key with an Ed25519 private key. The relay holds
// only the matching public key, so it can verify tokens but can never mint them:
// a compromised relay cannot impersonate devices, and a leaked token is useless
// for any other device and expires on its own.
//
// Binary layout (105 bytes), base64url-encoded when sent over HTTP:
//
//	version(1)=1 | wireguard pubkey(32) | expiry unix seconds(8, big endian) | ed25519 signature(64)
//
// The signature covers a domain-separation label plus the first 41 bytes.
package relaytoken

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

const (
	Version   byte = 1
	Size           = 1 + 32 + 8 + ed25519.SignatureSize // 105
	label          = "scale-relay-token-v1"
	MaxTTL         = 24 * time.Hour // verifier refuses tokens valid longer than this
	clockSkew      = 30 * time.Second
)

var (
	ErrFormat  = errors.New("relay token: malformed")
	ErrExpired = errors.New("relay token: expired")
	ErrTooLong = errors.New("relay token: lifetime too long")
	ErrSig     = errors.New("relay token: bad signature")
)

func signedPart(tok []byte) []byte {
	b := make([]byte, 0, len(label)+41)
	b = append(b, label...)
	return append(b, tok[:41]...)
}

// Mint creates a token for key valid for ttl.
func Mint(priv ed25519.PrivateKey, key [32]byte, ttl time.Duration, now time.Time) []byte {
	tok := make([]byte, Size)
	tok[0] = Version
	copy(tok[1:33], key[:])
	binary.BigEndian.PutUint64(tok[33:41], uint64(now.Add(ttl).Unix()))
	copy(tok[41:], ed25519.Sign(priv, signedPart(tok)))
	return tok
}

// Verify checks signature and expiry and returns the bound key and expiry.
func Verify(pub ed25519.PublicKey, tok []byte, now time.Time) (key [32]byte, exp time.Time, err error) {
	if len(tok) != Size || tok[0] != Version {
		return key, exp, ErrFormat
	}
	if !ed25519.Verify(pub, signedPart(tok), tok[41:]) {
		return key, exp, ErrSig
	}
	exp = time.Unix(int64(binary.BigEndian.Uint64(tok[33:41])), 0)
	if now.After(exp.Add(clockSkew)) {
		return key, exp, ErrExpired
	}
	if exp.After(now.Add(MaxTTL + clockSkew)) {
		return key, exp, ErrTooLong
	}
	copy(key[:], tok[1:33])
	return key, exp, nil
}

func Encode(tok []byte) string { return base64.RawURLEncoding.EncodeToString(tok) }

func Decode(s string) ([]byte, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) != Size {
		return nil, ErrFormat
	}
	return b, nil
}

// GenerateKeys returns a new signing keypair, base64-encoded for env vars.
func GenerateKeys() (privSeedB64, pubB64 string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv.Seed()), base64.StdEncoding.EncodeToString(pub), nil
}

// ParsePrivateSeed parses the base64 32-byte seed from GenerateKeys.
func ParsePrivateSeed(s string) (ed25519.PrivateKey, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != ed25519.SeedSize {
		return nil, fmt.Errorf("signing key must be a base64 %d-byte seed", ed25519.SeedSize)
	}
	return ed25519.NewKeyFromSeed(b), nil
}

// ParsePublicKey parses the base64 public key from GenerateKeys.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("verification key must be a base64 %d-byte ed25519 public key", ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(b), nil
}
