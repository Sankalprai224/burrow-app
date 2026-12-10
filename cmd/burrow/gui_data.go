package main

// Data behind the window's pages: latency probes, statistics, file sharing,
// the remembered device list and settings.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"burrow/internal/filedrop"
)

// --- latency and loss ---------------------------------------------------

const pingWindow = 30

var pingTime = regexp.MustCompile(`[=<]\s*(\d+(?:[.,]\d+)?)\s*ms`)

// pingOnce uses the system ping, which needs no privileges on either OS.
func pingOnce(ip string) (ms float64, ok bool) {
	args := []string{"-n", "-c", "1", "-W", "1", ip}
	if runtime.GOOS == "windows" {
		args = []string{"-n", "1", "-w", "1000", ip}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := commandContext(ctx, "ping", args...).Output()
	if err != nil {
		return 0, false
	}
	return parsePing(string(out))
}

func parsePing(out string) (float64, bool) {
	m := pingTime.FindStringSubmatch(out)
	if m == nil {
		return 0, false
	}
	v, err := strconv.ParseFloat(strings.Replace(m[1], ",", ".", 1), 64)
	return v, err == nil
}

type pingResult struct {
	LatencyMS float64 `json:"latency_ms"` // -1 = last probe was lost
	Sent      int     `json:"sent"`
	Lost      int     `json:"lost"`
}

type pinger struct {
	mu      sync.Mutex
	samples map[string][]float64 // newest last, -1 = lost
	busy    map[string]bool
	probe   func(string) (float64, bool)
}

func newPinger() *pinger {
	return &pinger{samples: map[string][]float64{}, busy: map[string]bool{}, probe: pingOnce}
}

// poke starts a probe unless one is already running for ip.
func (p *pinger) poke(ip string) {
	if net.ParseIP(ip) == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.busy[ip] {
		return
	}
	p.busy[ip] = true
	go func() {
		ms, ok := p.probe(ip)
		if !ok {
			ms = -1
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		s := append(p.samples[ip], ms)
		if len(s) > pingWindow {
			s = s[len(s)-pingWindow:]
		}
		p.samples[ip], p.busy[ip] = s, false
	}()
}

func (p *pinger) result(ip string) pingResult {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.samples[ip]
	r := pingResult{LatencyMS: -1, Sent: len(s)}
	for _, v := range s {
		if v < 0 {
			r.Lost++
		}
	}
	if len(s) > 0 {
		r.LatencyMS = s[len(s)-1]
	}
	return r
}

// --- statistics ---------------------------------------------------------

type guiStatPeer struct {
	Name         string `json:"name"`
	IP           string `json:"ip"`
	Online       bool   `json:"online"`
	Path         string `json:"path"` // "Direct" (peer to peer) or "Relay"
	RxBytes      int64  `json:"rx_bytes"`
	TxBytes      int64  `json:"tx_bytes"`
	HandshakeAge int64  `json:"handshake_age_s"`
	pingResult
}

type guiStats struct {
	Running        bool          `json:"running"`
	UptimeSeconds  int64         `json:"uptime_s"`
	NATType        string        `json:"nat"`
	LimiterDropped int64         `json:"limiter_dropped"`
	Peers          []guiStatPeer `json:"peers"`
}

func (g *guiServer) stats() (guiStats, error) {
	out := guiStats{Peers: []guiStatPeer{}}
	if _, running := g.snapshot(); !running {
		return out, nil
	}
	resp, err := ipcCall("stats")
	if err != nil {
		return out, errors.New("statistics need a newer background service: disconnect and connect again")
	}
	var d daemonStats
	if err := json.Unmarshal(resp.Data, &d); err != nil {
		return out, err
	}
	out.Running, out.UptimeSeconds, out.NATType, out.LimiterDropped = true, d.UptimeSeconds, d.NATType, d.LimiterDropped
	for _, p := range d.Peers {
		ip := overlayIPOnly(p.OverlayIP)
		online := peerOnline(p.Status)
		if online {
			g.ping.poke(ip)
		}
		out.Peers = append(out.Peers, guiStatPeer{
			Name: p.Name, IP: ip, Online: online, Path: shortTransport(p.Transport),
			RxBytes: p.RxBytes, TxBytes: p.TxBytes, HandshakeAge: p.LastHandshakeAg,
			pingResult: g.ping.result(ip),
		})
	}
	return out, nil
}

func peerOnline(status string) bool {
	return strings.HasPrefix(status, "HEALTHY") || status == "DEGRADED"
}

// --- remembered devices -------------------------------------------------

// The device list is kept so Home can show paired devices while disconnected.
func devicesPath() string { return filepath.Join(scaleDir(), "devices.json") }

func rememberDevices(peers []guiPeer) {
	saved := make([]guiPeer, len(peers))
	for i, p := range peers {
		p.Online, p.Path = false, ""
		saved[i] = p
	}
	data, err := json.Marshal(saved)
	if err != nil {
		return
	}
	if old, err := os.ReadFile(devicesPath()); err == nil && string(old) == string(data) {
		return
	}
	_ = writeSecureFile(devicesPath(), data, 0600)
}

func rememberedDevices() []guiPeer {
	peers := []guiPeer{}
	if data, err := os.ReadFile(devicesPath()); err == nil {
		_ = json.Unmarshal(data, &peers)
	}
	return peers
}

// --- file sharing -------------------------------------------------------

func (g *guiServer) target(peer string) (string, error) {
	snap, running := g.snapshot()
	if !running {
		return "", errors.New("connect first")
	}
	return trustedTarget(snap.Peers, peer)
}

func dropPort() int {
	if p := envPort("BURROW_DROP_PORT", filedrop.DefaultPort); p != 0 {
		return p
	}
	return filedrop.DefaultPort
}

// sendUpload streams the request body to the peer without storing it here.
func (g *guiServer) sendUpload(r *http.Request) (string, error) {
	name, err := filedrop.SanitizeName(r.URL.Query().Get("name"))
	if err != nil {
		return "", err
	}
	if r.ContentLength < 0 {
		return "", errors.New("unknown file size")
	}
	host, err := g.target(r.URL.Query().Get("peer"))
	if err != nil {
		return "", err
	}
	return filedrop.Send(r.Context(), host, dropPort(), name, r.ContentLength, io.LimitReader(r.Body, r.ContentLength), nil)
}

type inboxFile struct {
	Name string    `json:"name"`
	Size int64     `json:"size"`
	Time time.Time `json:"time"`
}

func listInbox() []inboxFile {
	out := []inboxFile{}
	ents, err := filedrop.List(inboxDir())
	if err != nil {
		return out
	}
	for _, e := range ents {
		if info, err := e.Info(); err == nil && info.Mode().IsRegular() {
			out = append(out, inboxFile{Name: e.Name(), Size: info.Size(), Time: info.ModTime()})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	return out
}

// clipText returns a received clipboard so the window can copy it.
func clipText(name string) (string, error) {
	clean, err := filedrop.SanitizeName(name)
	if err != nil || !strings.HasPrefix(clean, "clipboard-") || !strings.HasSuffix(clean, ".txt") {
		return "", errors.New("not a received clipboard")
	}
	path := filepath.Join(inboxDir(), clean)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > filedrop.MaxClipboardLen {
		return "", errors.New("cannot read that clipboard")
	}
	data, err := os.ReadFile(path)
	return string(data), err
}

func openInbox() error {
	dir := inboxDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	return openFolder(dir)
}

// --- settings -----------------------------------------------------------

// guiThemes must match the choices in gui/app.js; "" follows the system.
var guiThemes = []string{"", "light", "dark", "sand", "sage", "mist", "forest", "ocean", "dusk"}

type guiSettings struct {
	Theme             string   `json:"theme"`
	Links             []string `json:"links"`
	Interfaces        []string `json:"interfaces"`
	FailoverSupported bool     `json:"failover_supported"`
	EgressMbit        float64  `json:"egress_mbit"`
	AutoShape         bool     `json:"auto_shape"`
}

func readSettings() guiSettings {
	cfg := loadConfig()
	s := guiSettings{Theme: cfg.Theme, Links: cfg.Links, Interfaces: []string{}, FailoverSupported: runtime.GOOS == "linux",
		EgressMbit: cfg.EgressMbit, AutoShape: cfg.AutoShape}
	if s.Links == nil {
		s.Links = []string{}
	}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagUp != 0 && i.Flags&net.FlagLoopback == 0 && i.Name != firstNonEmpty(cfg.Interface, DefaultInterface) {
			s.Interfaces = append(s.Interfaces, i.Name)
		}
	}
	return s
}

func saveSettings(theme string, links []string) error {
	if !slices.Contains(guiThemes, theme) {
		return errors.New("unknown theme")
	}
	cfg := loadConfig()
	cfg.Theme = theme
	if links != nil {
		clean := parseLinks(strings.Join(links, ","))
		if len(clean) == 1 {
			return errors.New("backup link needs two different networks")
		}
		for _, l := range clean {
			if _, err := net.InterfaceByName(l); err != nil {
				return fmt.Errorf("no network interface called %q", l)
			}
		}
		cfg.Links = clean
	}
	return saveConfig(cfg)
}

func saveSpeedLimit(mbit float64, auto bool) error {
	if mbit < 0 || mbit > 1000 {
		return errors.New("the limit must be between 0 and 1000 Mbit/s")
	}
	cfg := loadConfig()
	cfg.EgressMbit, cfg.AutoShape = mbit, auto
	if err := saveConfig(cfg); err != nil {
		return err
	}
	_, _ = ipcCall("reload-limit") // not connected: read at the next connect
	return nil
}

// deleteAccount removes the account on the server, then everything local that
// belonged to it.
func (g *guiServer) deleteAccount(password string) error {
	if password == "" {
		return errors.New("enter your password to delete the account")
	}
	if err := apiCall("DELETE", "/api/user", map[string]string{"password": password}, nil); err != nil {
		return err
	}
	_ = g.disconnect()
	for _, p := range []string{tokenPath(), sessionPath(), devicesPath(), keyPath()} {
		_ = os.Remove(p)
	}
	return nil
}
