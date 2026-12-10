package main

// The Sharing, Speed test and Diagnostics pages and the per-device actions.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"burrow/internal/bwest"
)

// --- sharing ------------------------------------------------------------

type shareList struct {
	Owned    []shareRow `json:"owned"`
	Received []shareRow `json:"received"`
}

func listShares() (shareList, error) {
	l := shareList{Owned: []shareRow{}, Received: []shareRow{}}
	err := apiCall("GET", "/api/shares", nil, &l)
	return l, err
}

func createShare(deviceKey, email, ports string, hours int) error {
	if deviceKey == "" || !strings.Contains(email, "@") || strings.TrimSpace(ports) == "" {
		return errors.New("choose a device, enter your friend's email and choose what they can reach")
	}
	return apiCall("POST", "/api/shares", map[string]any{
		"device_public_key": deviceKey, "grantee_email": email, "ports": ports, "hours": hours,
	}, nil)
}

func removeShare(id uint) error {
	return apiCall("DELETE", "/api/shares/"+strconv.FormatUint(uint64(id), 10), nil, nil)
}

// --- speed test ---------------------------------------------------------

const (
	speedPort    = 5202 // same default as burrow-bw
	speedMaxMbit = 100.0
)

// ownPeersOnly drops datagrams from anything but this account's devices.
type ownPeersOnly struct {
	net.PacketConn
	allowed func(ip string) bool
}

func (c ownPeersOnly) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.PacketConn.ReadFrom(p)
		if err != nil {
			return n, addr, err
		}
		if u, ok := addr.(*net.UDPAddr); ok && c.allowed(u.IP.String()) {
			return n, addr, nil
		}
	}
}

// startSpeedResponder lets this account's other devices test their speed to us.
func startSpeedResponder(ctx context.Context) {
	pc, err := net.ListenPacket("udp4", net.JoinHostPort(overlayIPOnly(overlayIP), strconv.Itoa(speedPort)))
	if err != nil {
		fmt.Printf("speed test unavailable: %v\n", err)
		return
	}
	go func() {
		_ = bwest.Serve(ctx, ownPeersOnly{pc, func(ip string) bool { return trustedOwnPeer(currentSnapshot().Peers, ip) }})
		_ = pc.Close()
	}()
}

type speedStep struct {
	Offered   float64 `json:"offered"`
	Delivered float64 `json:"delivered"`
	Loss      float64 `json:"loss"`
	DelayMS   int64   `json:"delay_ms"`
}

type speedState struct {
	Running  bool        `json:"running"`
	Peer     string      `json:"peer"`
	Steps    []speedStep `json:"steps"`
	Capacity float64     `json:"capacity"` // Mbit/s, 0 until finished
	AtLeast  bool        `json:"at_least"`
	Bitrate  float64     `json:"bitrate"` // suggested streaming bitrate
	Error    string      `json:"error"`
}

type speedTest struct {
	mu sync.Mutex
	st speedState
}

func (t *speedTest) state() speedState {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.st
	s.Steps = append([]speedStep{}, t.st.Steps...)
	return s
}

// start measures the upload path from this device to host.
func (t *speedTest) start(host string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.st.Running {
		return errors.New("a speed test is already running")
	}
	addr, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(host, strconv.Itoa(speedPort)))
	if err != nil {
		return err
	}
	pc, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		return err
	}
	t.st = speedState{Running: true, Peer: host}
	go func() {
		defer pc.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		// The library's 40 ms delay limit suits tuning a stream, not Wi-Fi.
		cfg := bwest.Defaults(bwest.Config{StepDur: 700 * time.Millisecond, Cooldown: 300 * time.Millisecond,
			MaxInflation: 300 * time.Millisecond, MaxLoss: 0.05}, speedMaxMbit)
		res, err := bwest.Probe(ctx, pc, addr, cfg, func(s bwest.StepResult) {
			t.mu.Lock()
			defer t.mu.Unlock()
			t.st.Steps = append(t.st.Steps, speedStep{Offered: s.OfferedMbit, Delivered: s.DeliveredMbit, Loss: s.Loss, DelayMS: s.InflationP95.Milliseconds()})
		})
		t.mu.Lock()
		defer t.mu.Unlock()
		t.st.Running = false
		if err != nil {
			t.st.Error = "No answer. The other device needs this version of Burrow and must be connected."
			return
		}
		t.st.Capacity, t.st.AtLeast, t.st.Bitrate = res.CapacityMbit, res.AtLeast, res.RecommendedMbit
	}()
	return nil
}

// --- diagnostics --------------------------------------------------------

type check struct {
	Name   string `json:"name"`
	State  string `json:"state"` // "ok", "warn" or "bad"
	Detail string `json:"detail"`
}

func (g *guiServer) diagnose() map[string]any {
	var checks []check
	add := func(name string, ok bool, good, bad, badState string) {
		c := check{Name: name, State: "ok", Detail: good}
		if !ok {
			c.State, c.Detail = badState, bad
		}
		checks = append(checks, c)
	}
	server := strings.TrimSuffix(loadConfig().ControlServer, "/")
	start := time.Now()
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Get(server + "/")
	if err == nil {
		resp.Body.Close()
	}
	add("Control server", err == nil, fmt.Sprintf("Reachable in %d ms", time.Since(start).Milliseconds()), "Cannot reach "+redactURL(server)+". Check your internet connection.", "bad")
	add("Login", readSession().RefreshToken != "", "Signed in", "Not signed in", "bad")
	snap, running := g.snapshot()
	add("Background service", running, "Running", "Not connected. Turn the switch on.", "warn")
	if running {
		add("Server updates", snap.ControlOK, "Receiving your device list", "Last update from the server failed", "bad")
		add("Relay", snap.RelayConnected, "Connected, available as a fallback", "Not connected. Devices behind strict networks may be unreachable.", "warn")
		relayed, online := 0, 0
		for _, p := range snap.Peers {
			if peerOnline(p.Status) {
				online++
				if shortTransport(p.Transport) == "Relay" {
					relayed++
				}
			}
		}
		add("Direct connections", relayed == 0, fmt.Sprintf("%d online, none through the relay", online),
			fmt.Sprintf("%d of %d online devices go through the relay (slower)", relayed, online), "warn")
		add("NAT type", !strings.HasPrefix(snap.NATType, "Strict"), snap.NATType,
			snap.NATType+": direct connections are less likely", "warn")
		for _, p := range snap.Peers {
			if peerOnline(p.Status) {
				// "Online" only means the devices found each other.
				_, ok := pingOnce(overlayIPOnly(p.OverlayIP))
				add("Traffic", ok, "A device answered through the tunnel",
					"No reply from "+firstNonEmpty(p.Name, overlayIPOnly(p.OverlayIP))+". A firewall or another VPN, such as Tailscale, may be blocking it.", "bad")
				break
			}
		}
		data, err := os.ReadFile(hostsPath())
		add("Device names", err == nil && strings.Contains(string(data), hostsBegin) || len(snap.Peers) == 0, "Working",
			"Not written to the hosts file. Use IP addresses; antivirus may be blocking it.", "warn")
	}
	log := ""
	if data, err := os.ReadFile(upLogPath()); err == nil {
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		log = sanitize(strings.Join(lines[max(0, len(lines)-40):], "\n"))
	}
	return map[string]any{"checks": checks, "log": log}
}

// saveBugreport runs `burrow bugreport` and returns the file it wrote.
func saveBugreport() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if err := ensureScaleDir(); err != nil {
		return "", err
	}
	cmd := command(exe, "bugreport")
	cmd.Dir = scaleDir()
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("could not create the report: %w", err)
	}
	m := regexp.MustCompile(`(?m)^Wrote (.+?)\r?$`).FindSubmatch(out)
	if m == nil {
		return "", errors.New("the report did not say where it was saved")
	}
	return string(m[1]), nil
}

// --- device actions -----------------------------------------------------

var sshUser = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,31}$`)

// actionTarget checks the values that end up on a command line: the address must
// belong to a peer, and the user name cannot look like an option.
func (g *guiServer) actionTarget(peer, user string) (ip, login string, err error) {
	snap, running := g.snapshot()
	if !running {
		return "", "", errors.New("connect first")
	}
	for _, p := range snap.Peers {
		if v := overlayIPOnly(p.OverlayIP); v == peer && net.ParseIP(v) != nil {
			if user != "" && !sshUser.MatchString(user) {
				return "", "", errors.New("that is not a valid user name")
			}
			if user != "" {
				return v, user + "@" + v, nil
			}
			return v, v, nil
		}
	}
	return "", "", errors.New("unknown device")
}

func (g *guiServer) action(kind, peer, user string) error {
	ip, login, err := g.actionTarget(peer, user)
	if err != nil {
		return err
	}
	switch kind {
	case "ssh":
		return openSSH(login)
	case "rdp":
		return openRemoteDesktop(ip)
	case "moonlight":
		return openMoonlight()
	}
	return fmt.Errorf("unknown action on %s", runtime.GOOS)
}
