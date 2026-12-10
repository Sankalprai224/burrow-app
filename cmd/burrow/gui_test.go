package main

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestGUIAccessControlAndConnect(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("SUDO_USER", "")
	exited := make(chan error, 1)
	g := &guiServer{token: "tok", code: "once",
		snapshot: func() (RuntimeSnapshot, bool) { return RuntimeSnapshot{}, false },
		elevate:  func() (<-chan error, error) { return exited, nil }}
	srv := httptest.NewUnstartedServer(nil)
	srv.Config.Handler = g.handler(srv.Listener.Addr().String())
	srv.Start()
	defer srv.Close()

	call := func(method, path, token, host, body string) (int, string) {
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		req.Header.Set("X-Burrow-Token", token)
		if host != "" {
			req.Host = host
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(data)
	}

	for name, got := range map[string]int{
		"no token":     first(call("GET", "/api/state", "", "", "")),
		"wrong token":  first(call("POST", "/api/connect", "x", "", "")),
		"foreign host": first(call("GET", "/api/state", "tok", "evil.example", "")),
		"wrong code":   first(call("POST", "/api/session", "", "", `{"code":"nope"}`)),
	} {
		if got != http.StatusForbidden {
			t.Errorf("%s: got %d, want 403", name, got)
		}
	}
	if code, body := call("POST", "/api/session", "", "", `{"code":"once"}`); code != 200 || !strings.Contains(body, "tok") {
		t.Fatalf("session: %d %s", code, body)
	}
	if code, _ := call("POST", "/api/session", "", "", `{"code":"once"}`); code != http.StatusForbidden {
		t.Errorf("code reused: %d", code)
	}

	if code, body := call("POST", "/api/connect", "tok", "", ""); code != 200 || !strings.Contains(body, `"connecting":true`) {
		t.Fatalf("connect: %d %s", code, body)
	}
	exited <- errors.New("permission was not granted")
	deadline := time.Now().Add(2 * time.Second)
	for {
		st := g.state()
		if !st.Connecting && st.Error == "permission was not granted" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("failure not reported: %+v", st)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func first(code int, _ string) int { return code }

func TestGUIPagesAndInputChecks(t *testing.T) {
	for path := range guiAssets {
		name := strings.TrimPrefix(path, "/")
		if _, err := guiFiles.ReadFile("gui/" + firstNonEmpty(name, "index.html")); err != nil {
			t.Errorf("missing asset %s: %v", path, err)
		}
	}
	for out, want := range map[string]float64{
		"64 bytes from 100.64.0.2: icmp_seq=1 ttl=64 time=12.3 ms": 12.3,
		"Reply from 100.64.0.2: bytes=32 time<1ms TTL=128":         1,
		"Antwort von 100.64.0.2: Bytes=32 Zeit=7ms TTL=128":        7,
		"Reply from 100.64.0.1: Destination host unreachable.":     -1,
	} {
		got, ok := parsePing(out)
		if !ok {
			got = -1
		}
		if got != want {
			t.Errorf("parsePing(%q) = %v, want %v", out, got, want)
		}
	}
	for _, bad := range []string{"../token", "token", "clipboard-/../x.txt", "clipboard-x.bin"} {
		if _, err := clipText(bad); err == nil {
			t.Errorf("clipText accepted %q", bad)
		}
	}
	g := &guiServer{snapshot: func() (RuntimeSnapshot, bool) {
		return RuntimeSnapshot{Peers: []PeerSnap{{OverlayIP: "100.64.0.9", Name: "friend", Access: "guest", Status: "HEALTHY"}}}, true
	}}
	if _, err := g.target("100.64.0.9"); err == nil {
		t.Error("sending to another account's device was allowed")
	}
	if _, err := g.target("8.8.8.8"); err == nil {
		t.Error("sending to a non-peer was allowed")
	}
}

func TestGUIStaysUpUntilWindowCloses(t *testing.T) {
	now := time.Now()
	g := &guiServer{token: "tok", lastSeen: now}
	if g.finished(now.Add(2 * time.Hour)) {
		t.Error("stopped while a paused or sleeping window was still open")
	}
	srv := httptest.NewUnstartedServer(nil)
	srv.Config.Handler = g.handler(srv.Listener.Addr().String())
	srv.Start()
	defer srv.Close()
	req, _ := http.NewRequest("POST", srv.URL+"/api/bye", nil)
	req.Header.Set("X-Burrow-Token", "tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusNoContent {
		t.Fatalf("bye: %v %v", resp, err)
	}
	if !g.finished(time.Now().Add(time.Minute)) {
		t.Error("did not stop after the window closed")
	}
}
