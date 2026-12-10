package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestHostAllowed(t *testing.T) {
	for host, want := range map[string]bool{
		"127.0.0.1:47474": true, "localhost:47474": true, "LOCALHOST:47474": true,
		"evil.com:47474": false, "127.0.0.1": false, "127.0.0.1:1": false,
		"localhost.evil.com:47474": false, "": false, "10.0.0.1:47474": false,
	} {
		if got := hostAllowed(host, 47474); got != want {
			t.Errorf("hostAllowed(%q)=%v want %v", host, got, want)
		}
	}
}

func TestStatusHandler(t *testing.T) {
	k, _ := wgtypes.GeneratePrivateKey()
	pub := k.PublicKey()
	hexKey := ""
	for _, b := range pub {
		hexKey += string("0123456789abcdef"[b>>4]) + string("0123456789abcdef"[b&15])
	}
	snap := RuntimeSnapshot{Status: "CONNECTED", Peers: []PeerSnap{{OverlayIP: "100.64.0.2", PublicKey: pub.String(), Name: "box", Status: "HEALTHY", Transport: "Direct UDP"}}}
	stats := map[string]*wgStat{hexKey: {RxBytes: 10, TxBytes: 20, LastHandshake: time.Now().Add(-5 * time.Second)}}
	registerStatusExtra("test", func() any { return 42 })
	h := statusHandler(47474, func() RuntimeSnapshot { return snap }, func() map[string]*wgStat { return stats })

	get := func(path, host string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", path, nil)
		req.Host = host
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}
	if rr := get("/api/status", "attacker.example:47474"); rr.Code != 403 {
		t.Fatalf("rebind host got %d", rr.Code)
	}
	rr := get("/api/status", "127.0.0.1:47474")
	if rr.Code != 200 {
		t.Fatalf("got %d", rr.Code)
	}
	var doc struct {
		Status string
		Peers  []struct {
			Rx  int64 `json:"rx_bytes"`
			Tx  int64 `json:"tx_bytes"`
			Age int64 `json:"last_handshake_age_s"`
		}
		Extras map[string]any
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Status != "CONNECTED" || len(doc.Peers) != 1 || doc.Peers[0].Rx != 10 || doc.Peers[0].Tx != 20 || doc.Peers[0].Age < 4 || doc.Peers[0].Age > 8 {
		t.Fatalf("bad doc: %s", rr.Body)
	}
	if doc.Extras["test"] != float64(42) {
		t.Fatalf("extras: %v", doc.Extras)
	}
	if rr := get("/", "localhost:47474"); rr.Code != 200 || !strings.Contains(rr.Body.String(), "/api/status") {
		t.Fatalf("index %d", rr.Code)
	}
	if rr := get("/nope", "localhost:47474"); rr.Code != 404 {
		t.Fatalf("404 got %d", rr.Code)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/status", nil)
	req.Host = "localhost:47474"
	r2 := httptest.NewRecorder()
	h.ServeHTTP(r2, req)
	if r2.Code != 405 {
		t.Fatalf("POST got %d", r2.Code)
	}
}

func TestParseWGDump(t *testing.T) {
	m := parseWGDump("private_key=aa\npublic_key=ab\nrx_bytes=5\ntx_bytes=6\nlast_handshake_time_sec=100\npublic_key=cd\nrx_bytes=1\n")
	if m["ab"].RxBytes != 5 || m["ab"].TxBytes != 6 || m["ab"].LastHandshake.Unix() != 100 || m["cd"].RxBytes != 1 {
		t.Fatalf("%+v %+v", m["ab"], m["cd"])
	}
}
