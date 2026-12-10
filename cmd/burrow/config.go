package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// The default server is empty in the source. Builds set it with
// -ldflags "-X main.DefaultControlServer=... -X main.DefaultRelayURL=..."
// (see scripts/server.sh); otherwise use `burrow login --server --relay`.
var (
	DefaultControlServer string
	DefaultRelayURL      string
)

const (
	tokenFileName  = "token"
	keyFileName    = "wg.key"
	configFileName = "config.json"
	pidFileName    = "burrow.pid"
	statusFileName = "status.json"
)

type ClientConfig struct {
	ControlServer string `json:"control_server"`
	RelayURL      string `json:"relay_url"`
	Interface     string `json:"interface,omitempty"`
	Port          int    `json:"port,omitempty"`
	Theme         string `json:"theme,omitempty"` // GUI: "", "light" or "dark"
	// Links are network interfaces for failover, in priority order (Linux).
	Links      []string `json:"links,omitempty"`
	EgressMbit float64  `json:"egress_mbit,omitempty"` // upload limit, 0 = none
	AutoShape  bool     `json:"auto_shape,omitempty"`
}

func scaleDir() string {
	home := invokerHome()
	migrateOldDir(home)
	return filepath.Join(home, ".burrow")
}

func sessionPath() string { return filepath.Join(scaleDir(), "session.json") }
func tokenPath() string   { return filepath.Join(scaleDir(), tokenFileName) }
func configPath() string  { return filepath.Join(scaleDir(), configFileName) }
func pidPath() string     { return filepath.Join(scaleDir(), pidFileName) }
func statusPath() string  { return filepath.Join(scaleDir(), statusFileName) }

func ensureScaleDir() error {
	dir := scaleDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	chownToInvoker(dir)
	return nil
}

func writeSecureFile(path string, data []byte, perm os.FileMode) error {
	if err := ensureScaleDir(); err != nil {
		return err
	}
	if err := os.WriteFile(path, data, perm); err != nil {
		return err
	}
	chownToInvoker(path)
	return nil
}

var errNoServer = errors.New("no server set: run `burrow login --server https://HOST:8080 --relay wss://HOST:8443/derp`")

func loadConfig() ClientConfig {
	var cfg ClientConfig
	data, err := os.ReadFile(configPath())
	if err == nil {
		_ = json.Unmarshal(data, &cfg)
	}
	if cfg.ControlServer == "" {
		cfg.ControlServer = DefaultControlServer
	}
	if cfg.RelayURL == "" {
		cfg.RelayURL = DefaultRelayURL
	}
	return cfg
}

func saveConfig(cfg ClientConfig) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return writeSecureFile(configPath(), data, 0600)
}

func readToken() string {
	data, err := os.ReadFile(tokenPath())
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func writeToken(token string) error {
	return writeSecureFile(tokenPath(), []byte(token+"\n"), 0600)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return raw
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func requireAdmin(cmd string) error {
	if !isAdmin() {
		return fmt.Errorf("'burrow %s' needs %s.%s", cmd, privilegeName, adminHint(cmd))
	}
	return nil
}

func shortKey(k string) string {
	if len(k) > 8 {
		return k[:8] + "..."
	}
	return k
}

// DefaultTunnelMTU is deliberately small. Cellular paths commonly carry only
// about 1370-1400 bytes per packet, and a WireGuard packet is the tunnel MTU
// plus 60 bytes (direct) or 69 bytes (UDP relay). With 1420, full-size packets
// are silently dropped on such paths (measured: 100% loss on a phone hotspot).
// 1280 also matches the IPv6 minimum and Tailscale's default; it costs about
// 1% of throughput on good paths. Override with BURROW_MTU (576-1500).
const DefaultTunnelMTU = 1280

func tunMTU() int {
	if v := strings.TrimSpace(os.Getenv("BURROW_MTU")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 576 && n <= 1500 {
			return n
		}
	}
	return DefaultTunnelMTU
}
