package main

import (
	"net/http"
	"strings"
	"time"
)

// preferHTTPS upgrades an http:// control URL to https:// on the same host and
// port when the server answers TLS there with a valid certificate. Older saved
// configs use http://; the server serves both on one port during the move.
// If HTTPS is unavailable the original URL is returned unchanged.
func preferHTTPS(raw string) string {
	if !strings.HasPrefix(raw, "http://") {
		return raw
	}
	candidate := "https://" + strings.TrimPrefix(raw, "http://")
	c := &http.Client{Timeout: 4 * time.Second}
	resp, err := c.Get(strings.TrimSuffix(candidate, "/") + "/")
	if err != nil {
		return raw
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return raw
	}
	return candidate
}
