package main

// `burrow gui`: a small window for the client. It is a loopback web server plus
// a browser window in app mode, so there is no GUI toolkit to ship and Linux and
// Windows share the code. The GUI runs as the normal user; only `up` is started
// with elevated rights, and it keeps running after the window is closed.

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"burrow/internal/filedrop"
)

//go:embed gui
var guiFiles embed.FS

var guiAssets = map[string]string{
	"/":         "text/html; charset=utf-8",
	"/app.css":  "text/css; charset=utf-8",
	"/app.js":   "text/javascript; charset=utf-8",
	"/icon.svg": "image/svg+xml",
}

const (
	// The program stops soon after its window says it closed. Silence alone
	// proves little: browsers pause hidden windows and computers sleep, so the
	// fallback for a window that vanished without saying so is long.
	guiClosedExit  = 20 * time.Second
	guiIdleExit    = 24 * time.Hour
	connectTimeout = 60 * time.Second
)

func upLogPath() string { return filepath.Join(scaleDir(), "up.log") }

// lastLogError is the most useful line of a failed `up`.
func lastLogError() string {
	data, err := os.ReadFile(upLogPath())
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if _, msg, ok := strings.Cut(lines[i], "Error: "); ok {
			return msg
		}
	}
	return strings.TrimSpace(lines[len(lines)-1])
}

type guiPeer struct {
	Name   string `json:"name"`
	Alias  string `json:"alias"`
	Key    string `json:"key"`
	IP     string `json:"ip"`
	Host   string `json:"host"`
	Online bool   `json:"online"`
	Path   string `json:"path"`
	Access string `json:"access"`
}

type guiState struct {
	SignedIn   bool      `json:"signed_in"`
	Connected  bool      `json:"connected"`
	Connecting bool      `json:"connecting"`
	Error      string    `json:"error"`
	IP         string    `json:"ip"`
	Relay      bool      `json:"relay"`
	Peers      []guiPeer `json:"peers"`
	Version    string    `json:"version"`
	Theme      string    `json:"theme"`
	Host       string    `json:"host"`
	Key        string    `json:"key"` // this device
}

type guiServer struct {
	token string

	mu         sync.Mutex
	code       string // one-time code in the window's URL, swapped for token
	connecting time.Time
	lastError  string
	lastSeen   time.Time
	closedAt   time.Time // the window said goodbye; any later request cancels it
	ping       *pinger
	speed      speedTest

	// replaced in tests
	snapshot func() (RuntimeSnapshot, bool)
	elevate  func() (<-chan error, error)
}

func liveSnapshot() (snap RuntimeSnapshot, running bool) {
	resp, err := ipcCall("status") // not the status file: it can be stale
	if err != nil || json.Unmarshal(resp.Data, &snap) != nil {
		return snap, false
	}
	return snap, true
}

func (g *guiServer) state() guiState {
	snap, running := g.snapshot()
	g.mu.Lock()
	defer g.mu.Unlock()
	if running {
		g.connecting, g.lastError = time.Time{}, ""
	} else if !g.connecting.IsZero() && time.Since(g.connecting) > connectTimeout {
		g.connecting, g.lastError = time.Time{}, firstNonEmpty(lastLogError(), "Could not connect.")
	}
	st := guiState{
		SignedIn:   running || readSession().RefreshToken != "",
		Connected:  running,
		Connecting: !g.connecting.IsZero(),
		Error:      g.lastError,
		Version:    Version,
		Peers:      []guiPeer{},
	}
	if running {
		st.IP, st.Relay, st.Key = overlayIPOnly(snap.OverlayIP), snap.UsingRelay, snap.PublicKey
		for _, p := range snap.Peers {
			st.Peers = append(st.Peers, guiPeer{
				Name: p.Name, Key: p.PublicKey, Host: p.Host, IP: overlayIPOnly(p.OverlayIP), Access: p.Access,
				Online: peerOnline(p.Status),
				Path:   shortTransport(p.Transport),
			})
		}
		if len(st.Peers) > 0 {
			rememberDevices(st.Peers)
		}
	} else if st.SignedIn {
		st.Peers = rememberedDevices()
	}
	aliases := readAliases()
	for i := range st.Peers {
		st.Peers[i].Alias = aliases[st.Peers[i].Key]
	}
	st.Theme = loadConfig().Theme
	st.Host, _ = os.Hostname()
	return st
}

func (g *guiServer) connect() error {
	if _, running := g.snapshot(); running {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.connecting.IsZero() {
		return nil
	}
	_ = os.Remove(upLogPath())
	exited, err := g.elevate()
	if err != nil {
		return err
	}
	g.connecting, g.lastError = time.Now(), ""
	go func() {
		// `up` runs until disconnected, so an error here means it never started
		// or died. A nil result can also mean "launched" (Windows).
		if err := <-exited; err != nil {
			g.mu.Lock()
			g.connecting, g.lastError = time.Time{}, firstNonEmpty(lastLogError(), err.Error())
			g.mu.Unlock()
		}
	}()
	return nil
}

func signIn(name, email, password string, register bool) error {
	cfg := loadConfig()
	server := preferHTTPS(strings.TrimSuffix(cfg.ControlServer, "/"))
	if server == "" {
		return errNoServer
	}
	if register {
		if err := registerUserOnServer(server, name, email, password); err != nil {
			return fmt.Errorf("could not create account: %w", err)
		}
	}
	tokens, err := loginToServer(server, email, password)
	if err != nil {
		return fmt.Errorf("sign in failed: %w", err)
	}
	if err := saveTokens(tokens); err != nil {
		return err
	}
	cfg.ControlServer = server
	return saveConfig(cfg)
}

func (g *guiServer) disconnect() error {
	g.mu.Lock()
	g.connecting, g.lastError = time.Time{}, ""
	g.mu.Unlock()
	if _, running := g.snapshot(); !running {
		return nil
	}
	_, err := ipcCall("stop")
	return err
}

func randomHex() string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		panic(err) // no safe way to continue
	}
	return hex.EncodeToString(b)
}

// handler serves the page and the API. host is the only accepted Host header
// (DNS-rebinding protection); every API call also needs the token header, which
// another web page cannot know or send.
func (g *guiServer) handler(host string) http.Handler {
	reply := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	fail := func(w http.ResponseWriter, code int, err error) {
		reply(w, code, map[string]string{"error": err.Error()})
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'")
		if r.Host != host {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if kind, ok := guiAssets[r.URL.Path]; ok && r.Method == http.MethodGet {
			name := strings.TrimPrefix(r.URL.Path, "/")
			data, err := guiFiles.ReadFile("gui/" + firstNonEmpty(name, "index.html"))
			if err != nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", kind)
			_, _ = w.Write(data)
			return
		}
		var body struct {
			Code     string   `json:"code"`
			Name     string   `json:"name"`
			Email    string   `json:"email"`
			Password string   `json:"password"`
			Register bool     `json:"register"`
			Peer     string   `json:"peer"`
			Text     string   `json:"text"`
			Theme    string   `json:"theme"`
			Links    []string `json:"links"`
			Device   string   `json:"device"`
			Ports    string   `json:"ports"`
			Hours    int      `json:"hours"`
			ID       uint     `json:"id"`
			Kind     string   `json:"kind"`
			User     string   `json:"user"`
			Mbit     float64  `json:"mbit"`
			Auto     bool     `json:"auto"`
		}
		// /api/send carries a file: its body is streamed, not parsed.
		if r.Method == http.MethodPost && r.URL.Path != "/api/send" {
			_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 2*filedrop.MaxClipboardLen)).Decode(&body)
		}
		if r.Method == http.MethodPost && r.URL.Path == "/api/session" {
			g.mu.Lock()
			ok := g.code != "" && subtle.ConstantTimeCompare([]byte(body.Code), []byte(g.code)) == 1
			if ok {
				g.code = ""
			}
			g.mu.Unlock()
			if !ok {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			reply(w, http.StatusOK, map[string]string{"token": g.token})
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Burrow-Token")), []byte(g.token)) != 1 {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		g.mu.Lock()
		g.lastSeen, g.closedAt = time.Now(), time.Time{}
		if r.Method == http.MethodPost && r.URL.Path == "/api/bye" {
			g.closedAt = g.lastSeen
			g.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		g.mu.Unlock()

		var err error
		var data any // nil: answer with the current state
		switch r.Method + " " + r.URL.Path {
		case "GET /api/state":
		case "GET /api/stats":
			data, err = g.stats()
		case "GET /api/inbox":
			data = map[string]any{"dir": inboxDir(), "files": listInbox()}
		case "GET /api/clip":
			var text string
			text, err = clipText(r.URL.Query().Get("name"))
			data = map[string]string{"text": text}
		case "POST /api/inbox/open":
			err = openInbox()
		case "POST /api/send":
			var name string
			name, err = g.sendUpload(r)
			data = map[string]string{"name": name}
		case "POST /api/clip":
			var host string
			if len(body.Text) == 0 || len(body.Text) > filedrop.MaxClipboardLen {
				err = fmt.Errorf("text must be between 1 byte and 1 MiB")
			} else if host, err = g.target(body.Peer); err == nil {
				err = filedrop.SendClip(r.Context(), host, dropPort(), body.Text)
			}
		case "GET /api/settings":
			data = readSettings()
		case "POST /api/settings":
			if err = saveSettings(body.Theme, body.Links); err == nil {
				data = readSettings()
			}
		case "GET /api/shares":
			data, err = listShares()
		case "POST /api/shares":
			if err = createShare(body.Device, strings.TrimSpace(body.Email), body.Ports, body.Hours); err == nil {
				data, err = listShares()
			}
		case "POST /api/unshare":
			if err = removeShare(body.ID); err == nil {
				data, err = listShares()
			}
		case "GET /api/speed":
			data = g.speed.state()
		case "POST /api/speed":
			var host string
			if host, err = g.target(body.Peer); err == nil {
				if err = g.speed.start(host); err == nil {
					data = g.speed.state()
				}
			}
		case "GET /api/diagnostics":
			data = g.diagnose()
		case "POST /api/bugreport":
			var path string
			path, err = saveBugreport()
			data = map[string]string{"path": path}
		case "POST /api/action":
			err = g.action(body.Kind, body.Peer, strings.TrimSpace(body.User))
		case "POST /api/rename":
			err = renameDevice(body.Device, body.Name)
		case "POST /api/limit":
			if err = saveSpeedLimit(body.Mbit, body.Auto); err == nil {
				data = readSettings()
			}
		case "POST /api/delete-account":
			err = g.deleteAccount(body.Password)
		case "POST /api/login":
			err = signIn(strings.TrimSpace(body.Name), strings.TrimSpace(body.Email), body.Password, body.Register)
		case "POST /api/connect":
			err = g.connect()
		case "POST /api/disconnect":
			err = g.disconnect()
		case "POST /api/logout":
			if err = g.disconnect(); err == nil {
				// The local tokens are removed even if the server is unreachable.
				_ = endSession(loadConfig().ControlServer)
				_ = os.Remove(devicesPath())
			}
		default:
			http.NotFound(w, r)
			return
		}
		if err != nil {
			fail(w, http.StatusBadRequest, err)
			return
		}
		if data == nil {
			data = g.state()
		}
		reply(w, http.StatusOK, data)
	})
}

// finished reports whether the window is gone. Callers hold g.mu.
func (g *guiServer) finished(now time.Time) bool {
	if !g.closedAt.IsZero() {
		return now.Sub(g.closedAt) > guiClosedExit
	}
	return now.Sub(g.lastSeen) > guiIdleExit
}

// logWindowApp keeps messages from the console-less build in a file.
func logWindowApp() {
	_ = logToFile(filepath.Join(scaleDir(), "gui.log"))
}

func cmdGUI(args []string) error {
	if wantHelp("gui", args) {
		return nil
	}
	if os.Getenv("SUDO_USER") != "" && isAdmin() {
		return fmt.Errorf("run 'burrow gui' without sudo; it asks for permission when you connect")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	g := &guiServer{token: randomHex(), code: randomHex(), lastSeen: time.Now(), snapshot: liveSnapshot, elevate: startElevated, ping: newPinger()}
	srv := &http.Server{Handler: g.handler(ln.Addr().String()), ReadHeaderTimeout: 5 * time.Second}
	ensureMenuEntry()
	url := "http://" + ln.Addr().String() + "/#" + g.code
	if err := openWindow(url); err != nil {
		fmt.Println("Open this address in your browser:", url)
	}
	go func() {
		for range time.Tick(10 * time.Second) {
			g.mu.Lock()
			done := g.finished(time.Now())
			g.mu.Unlock()
			if done {
				_ = srv.Close()
				return
			}
		}
	}()
	fmt.Println("Burrow window opened. The VPN stays connected if you close it.")
	if err := srv.Serve(ln); err != http.ErrServerClosed {
		return err
	}
	return nil
}
