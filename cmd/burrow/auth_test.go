package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
)

func TestAccessTokenRenewsOnceThenReuses(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", t.TempDir())
	t.Setenv("SUDO_USER", "")
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_ = json.NewEncoder(w).Encode(tokenResponse{Token: "new-access", RefreshToken: "new-refresh", ExpiresIn: 900})
	}))
	defer srv.Close()

	// expires_in below the renew margin: due immediately
	if err := saveTokens(tokenResponse{Token: "old-access", RefreshToken: "old-refresh", ExpiresIn: 1}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if got := accessToken(srv.URL); got != "new-access" {
				t.Errorf("got %q", got)
			}
		}()
	}
	wg.Wait()
	if calls.Load() != 1 || readSession().RefreshToken != "new-refresh" {
		t.Fatalf("calls=%d session=%q", calls.Load(), readSession().RefreshToken)
	}
}
