package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// The access token (~/.burrow/token) lasts minutes. The session file holds the
// refresh token that renews it, so the user only logs in once.

type session struct {
	RefreshToken string `json:"refresh_token"`
	// RenewAt is on this machine's clock, computed from the server's
	// expires_in, so a wrong local clock does not matter.
	RenewAt time.Time `json:"renew_at"`
}

type tokenResponse struct {
	Token        string `json:"token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
}

const renewMargin = 2 * time.Minute

var (
	authMu     sync.Mutex
	authClient = &http.Client{Timeout: 10 * time.Second}
)

func readSession() (s session) {
	if data, err := os.ReadFile(sessionPath()); err == nil {
		_ = json.Unmarshal(data, &s)
	}
	return s
}

// saveTokens stores a login or refresh response. The refresh token is written
// first: losing the access token is harmless, losing the refresh token is not.
func saveTokens(t tokenResponse) error {
	s := session{RefreshToken: t.RefreshToken}
	if t.RefreshToken != "" {
		s.RenewAt = time.Now().Add(time.Duration(t.ExpiresIn)*time.Second - renewMargin)
	}
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err := writeSecureFile(sessionPath(), data, 0600); err != nil {
		return err
	}
	return writeToken(t.Token)
}

// lockSession stops the daemon and a CLI command from refreshing at once. A
// lock left by a crashed process is ignored after a short while.
func lockSession() (unlock func()) {
	path := sessionPath() + ".lock"
	for i := 0; i < 150; i++ {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err == nil {
			f.Close()
			return func() { _ = os.Remove(path) }
		}
		if st, err := os.Stat(path); err == nil && time.Since(st.ModTime()) > 20*time.Second {
			_ = os.Remove(path)
			continue
		}
		time.Sleep(100 * time.Millisecond)
	}
	return func() {}
}

// accessToken returns a usable access token, renewing it when it is about to
// expire. If renewal fails the stored token is returned and the server decides.
func accessToken(serverURL string) string {
	authMu.Lock()
	defer authMu.Unlock()
	due := func(s session) bool { return s.RefreshToken != "" && time.Now().After(s.RenewAt) }
	if due(readSession()) {
		defer lockSession()()
		if s := readSession(); due(s) { // another process may have renewed it
			if err := refreshSession(serverURL, s.RefreshToken); err != nil {
				log.Printf("could not renew login: %v", err)
			}
		}
	}
	return readToken()
}

func postRefreshToken(url, refresh string) (*http.Response, error) {
	body, err := json.Marshal(map[string]string{"refresh_token": refresh})
	if err != nil {
		return nil, err
	}
	return authClient.Post(url, "application/json", bytes.NewReader(body))
}

func refreshSession(serverURL, refresh string) error {
	resp, err := postRefreshToken(strings.TrimSuffix(serverURL, "/")+"/api/refresh", refresh)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		return fmt.Errorf("session expired, run 'burrow login' again")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("server returned %s", resp.Status)
	}
	var t tokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&t); err != nil {
		return err
	}
	if t.Token == "" || t.RefreshToken == "" {
		return fmt.Errorf("incomplete response from server")
	}
	return saveTokens(t)
}

// endSession revokes the login on the server and removes the local tokens.
func endSession(serverURL string) error {
	var err error
	if s := readSession(); s.RefreshToken != "" {
		var resp *http.Response
		if resp, err = postRefreshToken(strings.TrimSuffix(serverURL, "/")+"/api/logout", s.RefreshToken); err == nil {
			resp.Body.Close()
			if resp.StatusCode/100 != 2 {
				err = fmt.Errorf("server returned %s", resp.Status)
			}
		}
	}
	_ = os.Remove(tokenPath())
	_ = os.Remove(sessionPath())
	return err
}
