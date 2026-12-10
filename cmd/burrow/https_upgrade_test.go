package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPreferHTTPSKeepsURLWhenNoTLS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})) // plain HTTP only
	defer srv.Close()
	if got := preferHTTPS(srv.URL); got != srv.URL {
		t.Fatalf("must not switch to https when the server has no TLS, got %s", got)
	}
	if got := preferHTTPS("https://example.invalid:8080"); got != "https://example.invalid:8080" {
		t.Fatal("an https URL must be left alone")
	}
}

func TestPreferHTTPSIgnoresUntrustedCert(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})) // self-signed
	defer srv.Close()
	httpURL := "http://" + srv.Listener.Addr().String()
	if got := preferHTTPS(httpURL); got != httpURL {
		t.Fatalf("an untrusted certificate must not trigger the upgrade, got %s", got)
	}
}
