package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const defaultStatusPort = 47474

// Status extras: other features publish values shown under "extras" in /api/status.
var (
	statusExtrasMu sync.RWMutex
	statusExtras   = map[string]func() any{}
)

func registerStatusExtra(name string, fn func() any) {
	statusExtrasMu.Lock()
	statusExtras[name] = fn
	statusExtrasMu.Unlock()
}

func collectExtras() map[string]any {
	statusExtrasMu.RLock()
	defer statusExtrasMu.RUnlock()
	out := make(map[string]any, len(statusExtras))
	for k, fn := range statusExtras {
		out[k] = fn()
	}
	return out
}

type wgStat struct {
	RxBytes       int64
	TxBytes       int64
	LastHandshake time.Time
}

// parseWGDump parses the text returned by device.IpcGet, keyed by hex public key.
func parseWGDump(dump string) map[string]*wgStat {
	out := map[string]*wgStat{}
	var cur *wgStat
	for _, line := range strings.Split(dump, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "public_key":
			cur = &wgStat{}
			out[v] = cur
		case "rx_bytes":
			if cur != nil {
				cur.RxBytes, _ = strconv.ParseInt(v, 10, 64)
			}
		case "tx_bytes":
			if cur != nil {
				cur.TxBytes, _ = strconv.ParseInt(v, 10, 64)
			}
		case "last_handshake_time_sec":
			if cur != nil {
				if s, _ := strconv.ParseInt(v, 10, 64); s > 0 {
					cur.LastHandshake = time.Unix(s, 0)
				}
			}
		}
	}
	return out
}

func liveWGStats() map[string]*wgStat {
	if WgDevice == nil {
		return nil
	}
	dump, err := WgDevice.IpcGet()
	if err != nil {
		return nil
	}
	return parseWGDump(dump)
}

type statusPeer struct {
	PeerSnap
	RxBytes         int64 `json:"rx_bytes"`
	TxBytes         int64 `json:"tx_bytes"`
	LastHandshakeAg int64 `json:"last_handshake_age_s"` // -1 = never
}

type statusDoc struct {
	RuntimeSnapshot
	Peers  []statusPeer   `json:"peers"`
	Now    time.Time      `json:"now"`
	Extras map[string]any `json:"extras"`
}

func buildStatus(snap RuntimeSnapshot, stats map[string]*wgStat, now time.Time) statusDoc {
	doc := statusDoc{RuntimeSnapshot: snap, Now: now, Extras: collectExtras(), Peers: []statusPeer{}}
	for _, p := range snap.Peers {
		sp := statusPeer{PeerSnap: p, LastHandshakeAg: -1}
		if key, err := wgtypes.ParseKey(p.PublicKey); err == nil {
			if st := stats[hex.EncodeToString(key[:])]; st != nil {
				sp.RxBytes, sp.TxBytes = st.RxBytes, st.TxBytes
				if !st.LastHandshake.IsZero() {
					sp.LastHandshakeAg = int64(now.Sub(st.LastHandshake).Seconds())
				}
			}
		}
		doc.Peers = append(doc.Peers, sp)
	}
	sort.SliceStable(doc.Peers, func(i, j int) bool { return doc.Peers[i].OverlayIP < doc.Peers[j].OverlayIP })
	return doc
}

// hostAllowed rejects requests whose Host header is not the loopback name:port
// we serve on (DNS-rebinding protection).
func hostAllowed(host string, port int) bool {
	p := strconv.Itoa(port)
	return host == "127.0.0.1:"+p || strings.EqualFold(host, "localhost:"+p)
}

func statusHandler(port int, snapFn func() RuntimeSnapshot, statsFn func() map[string]*wgStat) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(buildStatus(snapFn(), statsFn(), time.Now()))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(statusPageHTML))
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !hostAllowed(r.Host, port) {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'")
		mux.ServeHTTP(w, r)
	})
}

func currentSnapshot() RuntimeSnapshot {
	snapshotMu.RLock()
	defer snapshotMu.RUnlock()
	return snapshot
}

func envPort(name string, def int) int {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 || n > 65535 {
		log.Printf("ignoring invalid %s=%q", name, v)
		return def
	}
	return n
}

func startStatusWeb(ctx context.Context) {
	port := envPort("BURROW_STATUS_PORT", defaultStatusPort)
	if port == 0 {
		return
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		log.Printf("status page unavailable: %v", err)
		return
	}
	srv := &http.Server{
		Handler:           statusHandler(port, currentSnapshot, liveWGStats),
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Println(fmt.Sprintf("Status page: http://127.0.0.1:%d/", port))
	go func() { _ = srv.Serve(ln) }()
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
}
