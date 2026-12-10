package main

// Each account gets its own device key, so signing in with another account on
// the same computer just works.

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// accountID is the account in the saved access token, or "" if there is none.
// It only names a local file; the server is what verifies the token.
func accountID() string {
	parts := strings.Split(readToken(), ".")
	if len(parts) != 3 {
		return ""
	}
	data, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		Sub string `json:"sub"`
	}
	if json.Unmarshal(data, &claims) != nil || strings.Trim(claims.Sub, "0123456789") != "" {
		return ""
	}
	return claims.Sub
}

func legacyKeyPath() string { return filepath.Join(scaleDir(), keyFileName) }

func keyPath() string {
	if id := accountID(); id != "" {
		return filepath.Join(scaleDir(), "wg-"+id+".key")
	}
	return legacyKeyPath()
}

// adoptLegacyKey gives the old single key to the account that connects first.
func adoptLegacyKey() {
	path := keyPath()
	if path == legacyKeyPath() {
		return
	}
	if _, err := os.Stat(path); os.IsNotExist(err) {
		_ = os.Rename(legacyKeyPath(), path)
	}
}

// setKeyAside is for a key the server says belongs to someone else.
func setKeyAside() error {
	path := keyPath()
	return os.Rename(path, path+".other-account")
}
