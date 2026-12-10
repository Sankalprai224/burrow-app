package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"burrow/internal/vpn"

	"github.com/joho/godotenv"
	"github.com/pion/stun/v2"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	pollInterval      = 30 * time.Second
	keepAliveInterval = 25
)

var WgDevice *device.Device

// polledPeers is the set of peer keys configured by the previous poll cycle.
// Only the poll goroutine touches it. It lets us remove vanished peers
// individually instead of replace_peers=true, which makes wireguard-go drop
// every session and re-handshake all peers on every poll.
var polledPeers = map[string]struct{}{}

var lastPeerMode sync.Map

var (
	cachedSrflx     *Endpoint
	cachedSrflxLock sync.Mutex
	stunMu          sync.Mutex
	stunRunning     bool
)

type Endpoint struct {
	IP       string `json:"ip"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	Type     string `json:"type"`
}

// PortRule mirrors pkg/types.PortRule (what a guest peer may reach).
type PortRule struct {
	Proto string `json:"proto"`
	From  int    `json:"from"`
	To    int    `json:"to"`
}

type PeerInfo struct {
	ID         string     `json:"id"`
	PublicKey  string     `json:"public_key"`
	Name       string     `json:"name,omitempty"`
	Access     string     `json:"access,omitempty"`  // "own" (default), "guest", "shared"; see pkg/types.PeerInfo
	Inbound    []PortRule `json:"inbound,omitempty"` // ports this peer may reach on THIS device (guests only)
	Endpoints  []Endpoint `json:"endpoints,omitempty"`
	AllowedIPs []string   `json:"allowed_ips"`
}

type PeerConfig struct {
	PublicKey  string   `json:"public_key"`
	AllowedIPs []string `json:"allowed_ips"`
	Endpoint   string   `json:"endpoint,omitempty"`
}

type PollResponse struct {
	Peers      []PeerInfo `json:"peers"`
	RelayToken string     `json:"relay_token"` // per-device relay credential, refreshed every poll
}

type RegistrationConfig struct {
	AssignedIP string `json:"assigned_ip"`
	RelayToken string `json:"relay_token"`
}

var listenPort = 51820

var (
	vpnCtx      context.Context
	vpnCancel   context.CancelFunc
	snapshotMu  sync.RWMutex
	snapshot    RuntimeSnapshot
	lastPeers   []PeerInfo
	controlOK   atomic.Bool
	overlayIP   string
	pubKeyStr   string
	controlURL  string
	relayURLStr string
	ifaceName   string
	tunDevice   tun.Device
	startedAt   time.Time
	activeBind  *vpn.HybridBind // for statistics
)

func cmdUp(args []string) error {
	if wantHelp("up", args) {
		return nil
	}
	if readToken() == "" && strings.TrimSpace(os.Getenv("AUTH_TOKEN")) == "" {
		return fmt.Errorf("you are not signed in.%s", hint("Run:  burrow login", "Then:  "+upCommand))
	}
	if err := requireAdmin("up"); err != nil {
		return err
	}
	if pid, ok := runningPID(); ok {
		return fmt.Errorf("Burrow VPN is already running (pid %d).%s", pid, hint("Check:  burrow status", "Stop:   burrow down"))
	}

	if len(args) > 0 && args[0] == "--log" { // started by the GUI: no terminal
		if err := logToFile(upLogPath()); err != nil {
			return err
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	vpnCtx = ctx
	vpnCancel = cancel
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		select {
		case <-sigCh:
			cancel()
		case <-ctx.Done():
		}
	}()

	return runVPN(ctx)
}

func logToFile(path string) error {
	if err := ensureScaleDir(); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	chownToInvoker(path)
	os.Stdout, os.Stderr = f, f
	log.SetOutput(f)
	return nil
}

func runVPN(ctx context.Context) error {
	debug.SetGCPercent(200)
	applyProcessTweaks()
	if err := godotenv.Load(".env"); err != nil {
		log.Println("No .env file found, using environment variables.")
	}

	log.Println("🔍 DEBUG: Testing IP Detection immediately...")
	if _, err := getLocalIPs(); err != nil {
		log.Printf("Error getting IPs: %v", err)
	}

	cfg := loadConfig()
	wgIface := firstNonEmpty(os.Getenv("WG_INTERFACE"), cfg.Interface, DefaultInterface)
	ifaceName = wgIface

	if envPort := os.Getenv("WG_PORT"); envPort != "" {
		var err error
		listenPort, err = strconv.Atoi(envPort)
		if err != nil {
			return fmt.Errorf("invalid WG_PORT: %w", err)
		}
	} else if cfg.Port > 0 {
		listenPort = cfg.Port
	}
	log.Printf("Starting WireGuard on %s : %d", wgIface, listenPort)

	serverURL := preferHTTPS(strings.TrimSuffix(firstNonEmpty(cfg.ControlServer, os.Getenv("WG_CONTROL_SERVER")), "/"))
	authToken := firstNonEmpty(accessToken(serverURL), strings.TrimSpace(os.Getenv("AUTH_TOKEN")))
	relayURL := firstNonEmpty(cfg.RelayURL, os.Getenv("RELAY_URL"))
	controlURL = serverURL
	relayURLStr = relayURL

	if authToken == "" {
		return fmt.Errorf("Please run 'burrow login' first")
	}
	if serverURL == "" || relayURL == "" {
		return fmt.Errorf("control server and relay URL must be set (run 'burrow login --server ... --relay ...')")
	}

	privKey, pubKey, err := generateOrLoadKeys()
	if err != nil {
		return fmt.Errorf("key setup failed: %w", err)
	}
	pubKeyStr = pubKey.String()

	log.Println("Registering with control server...")
	regConfig, err := registerDeviceAndGetIP(serverURL, pubKey.String(), authToken)
	if errors.Is(err, errKeyTaken) { // left by another account: use a new one
		if err = setKeyAside(); err == nil {
			if privKey, pubKey, err = generateOrLoadKeys(); err == nil {
				pubKeyStr = pubKey.String()
				regConfig, err = registerDeviceAndGetIP(serverURL, pubKeyStr, authToken)
			}
		}
	}
	if err != nil {
		return fmt.Errorf("failed to register device: %w", err)
	}
	log.Printf("Successfully registered. Assigned IP: %s", regConfig.AssignedIP)
	overlayIP = regConfig.AssignedIP

	log.Println("⚡ Starting Userspace WireGuard Engine (Hybrid Mode)...")

	tunDev, err := createTUN(wgIface)
	if err != nil {
		return fmt.Errorf("failed to create TUN device: %w", err)
	}
	tunDevice = tunDev

	bind, err := vpn.NewHybridBind(listenPort, relayURL, hexKey(pubKey), vpn.WithRelayToken(regConfig.RelayToken), vpn.WithPrivateKey([32]byte(privKey)))
	if err != nil {
		removeAdapter(tunDevice, wgIface)
		return fmt.Errorf("failed to create HybridBind: %w", err)
	}

	logger := device.NewLogger(device.LogLevelError, fmt.Sprintf("[%s] ", wgIface))
	WgDevice = device.NewDevice(tunDev, bind, logger)
	WgDevice.Up()

	if err := configureAdapter(tunDev, wgIface, regConfig.AssignedIP, listenPort); err != nil {
		log.Printf("Warning: Manual IP setup failed: %v", err)
	}

	conf := fmt.Sprintf(`private_key=%s
`, hexKey(privKey))

	log.Println("Applying WireGuard configuration (private key only)...")

	done := make(chan error, 1)
	go func() {
		done <- WgDevice.IpcSet(conf)
	}()

	select {
	case err := <-done:
		if err != nil {
			teardownVPN(bind, wgIface)
			return fmt.Errorf("IpcSet failed: %w", err)
		}
		log.Println("applied successfully.")
	case <-time.After(5 * time.Second):
		teardownVPN(bind, wgIface)
		return fmt.Errorf("IpcSet timed out, check hybridbind implementation")
	}

	ensureCoexist(wgIface)
	startedAt, activeBind = time.Now(), bind
	if err := writePID(); err != nil {
		log.Printf("Warning: failed to write pid file: %v", err)
	}
	if err := startIPC(vpnCancel); err != nil {
		log.Printf("Warning: status socket unavailable: %v", err)
	}
	publishSnapshot(bind)
	printConnectedBanner()

	startLocalServices(ctx)
	startNetworkTuning(ctx, bind, relayURL) // egress limit / autoshape / link failover (tuning.go)
	log.Println("Client running. Starting polling loop...")

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		bind.RunControlLoop()
	}()
	go func() {
		defer wg.Done()
		runServerPollingLoop(ctx, bind, serverURL, pubKey.String(), authToken)
	}()
	go func() {
		defer wg.Done()
		HealthMonitor(ctx, bind)
	}()

	trickleSTUN(bind, &http.Client{Timeout: 10 * time.Second}, serverURL, pubKey.String(), authToken)

	<-ctx.Done()
	log.Println("Shutdown signal received.")
	stopNetworkTuning()
	removeGuard()
	teardownVPN(bind, wgIface)
	wg.Wait()
	removeDeviceNames() // after the poll loop has stopped writing them
	removeCoexist(wgIface)
	fmt.Println("Disconnected.")
	return nil
}

func printConnectedBanner() {
	fmt.Println()
	fmt.Println("Connected.")
	printKV("Your IP", overlayIP)
	printKV("Adapter", ifaceName)
	fmt.Println()
	fmt.Println("  Other window:  burrow status    burrow peers")
	fmt.Println("  Stop:          " + downCommand + "    or Ctrl+C here")
	fmt.Println("  Leave this window open.")
	fmt.Println()
}

func runServerPollingLoop(ctx context.Context, bind *vpn.HybridBind, serverURL, publicKey, authToken string) {
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	httpClient := &http.Client{Timeout: 10 * time.Second}

	performPollCycle(bind, httpClient, serverURL, publicKey, authToken)

	for {
		select {
		case <-ticker.C:
			performPollCycle(bind, httpClient, serverURL, publicKey, authToken)
		case <-ctx.Done():
			log.Println("Gracefully stopping polling loop...")
			return
		}
	}
}

func performPollCycle(bind *vpn.HybridBind, client *http.Client, serverURL, publicKey, authToken string) {
	authToken = firstNonEmpty(accessToken(serverURL), authToken)
	localEps, _ := getLocalIPs()
	updateHeartbeat(client, serverURL, publicKey, authToken, getCachedSrflx(), localEps)
	trickleSTUN(bind, client, serverURL, publicKey, authToken)

	pollResp, err := pollServer(client, serverURL, authToken, publicKey)
	if err != nil || pollResp == nil {
		controlOK.Store(false)
		publishSnapshot(bind)
		return
	}
	controlOK.Store(true)
	bind.SetRelayToken(pollResp.RelayToken) // keep the relay credential fresh (no-op when empty)
	// Guests/shared peers from other accounts are only allowed with a firewall in place.
	pollResp.Peers = enforceGuestPolicy(ifaceName, pollResp.Peers, applyGuard)
	snapshotMu.Lock()
	lastPeers = pollResp.Peers
	snapshotMu.Unlock()
	applyDeviceNames(namedPeers(pollResp.Peers, publicKey))
	ensureCoexist(ifaceName)

	var ipcBuilder strings.Builder
	candidates := map[[32]byte][]netip.AddrPort{}
	seenPeers := make(map[string]bool)

	for _, peer := range pollResp.Peers {
		if peer.PublicKey == publicKey {
			continue
		}

		// 2. HEX CONVERSION
		peerKeyBytes, err := wgtypes.ParseKey(peer.PublicKey)
		if err != nil {
			log.Printf(" Invalid key %s, skipping", peer.PublicKey[:8])
			continue
		}
		hexPeerKey := hex.EncodeToString(peerKeyBytes[:])
		seenPeers[hexPeerKey] = true
		bind.AddRelayPeer(peerKeyBytes) // lets the UDP relay path identify this peer

		// 3. IP VALIDATION (The actual fix for Error -22)
		// Strip any existing mask from peer.ID (e.g., "100.64.0.7/24" -> "100.64.0.7")
		cleanIP := strings.Split(peer.ID, "/")[0]
		parsedIP := net.ParseIP(cleanIP)
		if parsedIP == nil {
			log.Printf(" Peer %s has invalid IP '%s', skipping", peer.PublicKey[:8], peer.ID)
			continue
		}

		// 4. PEER BLOCK
		ipcBuilder.WriteString("public_key=" + hexPeerKey + "\n")
		ipcBuilder.WriteString("replace_allowed_ips=true\n")
		ipcBuilder.WriteString("allowed_ip=" + cleanIP + "/32\n")
		ipcBuilder.WriteString("persistent_keepalive_interval=15\n")

		// Direct once a path has proved itself both ways, otherwise the relay.
		candidates[[32]byte(peerKeyBytes)] = addrPorts(peer.Endpoints)
		ipcBuilder.WriteString("endpoint=" + peerEndpoint(bind, [32]byte(peerKeyBytes)) + "\n")
	}
	bind.SetPeerCandidates(candidates)

	for key := range polledPeers {
		if !seenPeers[key] {
			ipcBuilder.WriteString("public_key=" + key + "\nremove=true\n")
		}
	}
	polledPeers = make(map[string]struct{}, len(seenPeers))
	for key := range seenPeers {
		polledPeers[key] = struct{}{}
	}

	// 5. APPLY EVERYTHING AT ONCE
	if ipcBuilder.Len() > 0 {
		configBlob := ipcBuilder.String()
		if err := WgDevice.IpcSet(configBlob); err != nil {
			log.Printf("❌ IPC Error. Full config attempted:\n%s", configBlob)
			log.Printf("❌ Detailed Error: %v", err)
		}
	}
	publishSnapshot(bind)
}

func pollServer(client *http.Client, serverURL, authToken, clientPubKey string) (*PollResponse, error) {
	req, err := http.NewRequest("GET", serverURL+"/api/poll", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+authToken)
	req.Header.Set("X-Device-Public-Key", clientPubKey)

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status: %s", resp.Status)
	}

	var pollResp PollResponse
	if err := json.NewDecoder(resp.Body).Decode(&pollResp); err != nil {
		return nil, err
	}
	return &pollResp, nil
}

var errKeyTaken = errors.New("this device key belongs to a different account")

func registerDeviceAndGetIP(serverURL, publicKey, authToken string) (*RegistrationConfig, error) {
	name, _ := os.Hostname()
	payload, _ := json.Marshal(map[string]interface{}{"public_key": publicKey, "name": name})
	req, err := http.NewRequest("POST", serverURL+"/api/devices/register", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+authToken)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusConflict {
		return nil, errKeyTaken
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status: %s", resp.Status)
	}
	var config RegistrationConfig
	if err := json.NewDecoder(resp.Body).Decode(&config); err != nil {
		return nil, err
	}
	return &config, nil
}

func generateOrLoadKeys() (wgtypes.Key, wgtypes.Key, error) {
	if err := ensureScaleDir(); err != nil {
		return wgtypes.Key{}, wgtypes.Key{}, err
	}
	adoptLegacyKey()
	path := keyPath()

	if data, err := os.ReadFile(path); err == nil {
		keyStr := strings.TrimSpace(string(data))
		if k, err := wgtypes.ParseKey(keyStr); err == nil {
			return k, k.PublicKey(), nil
		}
	}

	key, err := wgtypes.GenerateKey()
	if err != nil {
		return wgtypes.Key{}, wgtypes.Key{}, err
	}

	if err := writeSecureFile(path, []byte(key.String()), 0600); err != nil {
		log.Printf("Warning: failed to save key to disk: %v", err)
	}

	return key, key.PublicKey(), nil
}

func hexKey(k wgtypes.Key) string {
	return hex.EncodeToString(k[:])
}

func teardownVPN(bind *vpn.HybridBind, iface string) {
	if WgDevice != nil {
		WgDevice.Close()
		WgDevice = nil
	}
	if bind != nil {
		bind.Shutdown()
	}
	removeAdapter(tunDevice, iface)
	tunDevice = nil
	restoreProcessTweaks()
	removePID()
	ipcCleanup()
	_ = os.Remove(statusPath())
	time.Sleep(200 * time.Millisecond)
}

func peerStatus(last time.Time, relay bool) string {
	if last.IsZero() {
		return "OFFLINE"
	}
	age := time.Since(last)
	if age <= 10*time.Second {
		if relay {
			return "HEALTHY (Relay)"
		}
		return "HEALTHY"
	}
	if age <= 20*time.Second {
		return "DEGRADED"
	}
	return "OFFLINE"
}

func publishSnapshot(bind *vpn.HybridBind) {
	if bind == nil {
		return
	}
	snapshotMu.RLock()
	peersSrc := append([]PeerInfo(nil), lastPeers...)
	snapshotMu.RUnlock()
	pongs := bind.SnapshotPongs()
	names := deviceNames(namedPeers(peersSrc, pubKeyStr))
	relay := false // true if any reachable peer goes through the relay
	peers := make([]PeerSnap, 0, len(peersSrc))
	online := 0
	for _, peer := range peersSrc {
		if peer.PublicKey == pubKeyStr {
			continue
		}
		peerKeyBytes, err := wgtypes.ParseKey(peer.PublicKey)
		if err != nil {
			continue
		}
		hexPeerKey := hex.EncodeToString(peerKeyBytes[:])
		transport := "Direct UDP"
		_, isDirect := bind.DirectPath([32]byte(peerKeyBytes))
		dead := !isDirect
		if dead {
			transport = bind.RelayMode()
		}
		last := pongs[hexPeerKey]
		st := peerStatus(last, dead)
		if strings.HasPrefix(st, "HEALTHY") {
			online++
			relay = relay || dead
		}
		peers = append(peers, PeerSnap{
			OverlayIP: peer.ID,
			PublicKey: peer.PublicKey,
			Name:      peer.Name,
			Host:      names[peer.PublicKey],
			Access:    peer.Access,
			Transport: transport,
			LastPong:  last,
			Status:    st,
		})
	}
	nat := natType(mappedAddrs())
	snap := RuntimeSnapshot{
		Status:         "CONNECTED",
		Interface:      ifaceName,
		OverlayIP:      overlayIP,
		PublicKey:      pubKeyStr,
		ControlServer:  redactURL(controlURL),
		ControlOK:      controlOK.Load(),
		RelayServer:    redactURL(relayURLStr),
		RelayConnected: bind.RelayConnected(),
		NATType:        nat,
		UsingRelay:     relay,
		ActivePeers:    online,
		Peers:          peers,
	}
	snapshotMu.Lock()
	snapshot = snap
	snapshotMu.Unlock()
	writeSnapshotFile(snap)
}

func getCachedSrflx() *Endpoint {
	cachedSrflxLock.Lock()
	defer cachedSrflxLock.Unlock()
	return cachedSrflx
}

func setCachedSrflx(ep *Endpoint) {
	cachedSrflxLock.Lock()
	defer cachedSrflxLock.Unlock()
	cachedSrflx = ep
}

func trickleSTUN(bind *vpn.HybridBind, client *http.Client, serverURL, publicKey, authToken string) {
	stunMu.Lock()
	if stunRunning {
		stunMu.Unlock()
		return
	}
	stunRunning = true
	stunMu.Unlock()

	go func() {
		defer func() {
			stunMu.Lock()
			stunRunning = false
			stunMu.Unlock()
		}()

		var mapped []Endpoint
		for _, server := range stunServers {
			if ep, err := performSTUN(bind, server); err == nil && ep != nil {
				mapped = append(mapped, *ep)
			}
		}
		setMapped(mapped)
		localEps, _ := getLocalIPs()
		bind.SetOwnAddrs(addrPorts(append(append([]Endpoint(nil), mapped...), localEps...)))
		if len(mapped) == 0 {
			return
		}
		setCachedSrflx(&mapped[0])
		if len(mapped) > 1 && mapped[1] != mapped[0] {
			localEps = append(localEps, mapped[1])
		}
		if err := updateHeartbeat(client, serverURL, publicKey, authToken, &mapped[0], localEps); err != nil {
			log.Printf("Trickle ICE: heartbeat failed: %v", err)
		}
	}()
}

func performSTUN(bind *vpn.HybridBind, stunServer string) (*Endpoint, error) {
	serverAddr, err := net.ResolveUDPAddr("udp4", stunServer)
	if err != nil {
		return nil, err
	}

	msg := stun.MustBuild(stun.BindingRequest, stun.TransactionID)

	if err := bind.SendRaw(msg.Raw, serverAddr); err != nil {
		return nil, err
	}

	timeout := time.After(2 * time.Second)
	for {
		select {
		case pkt := <-bind.StunRxChan:
			if vpn.VerifyStun(pkt.Data) {
				resp := new(stun.Message)
				resp.Raw = pkt.Data
				if err := resp.Decode(); err == nil && resp.TransactionID == msg.TransactionID {
					var xorAddr stun.XORMappedAddress
					if err := xorAddr.GetFrom(resp); err == nil {
						return &Endpoint{
							IP:       xorAddr.IP.String(),
							Port:     xorAddr.Port,
							Protocol: "udp",
							Type:     "srflx",
						}, nil
					}
				}
			}
		case <-timeout:
			return nil, fmt.Errorf("STUN timeout")
		}
	}
}

func updateHeartbeat(client *http.Client, serverUrl, publicKey, authToken string, srflx *Endpoint, hostEps []Endpoint) error {

	type heartBeatPayload struct {
		SrflxEndpoint *Endpoint  `json:"srflx_endpoint,omitempty"`
		HostEndpoints []Endpoint `json:"host_endpoints"`
	}

	payload := heartBeatPayload{
		SrflxEndpoint: srflx,
		HostEndpoints: hostEps,
	}

	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	req, err := http.NewRequest("POST", serverUrl+"/api/devices/heartbeat", bytes.NewReader(payloadBytes))
	if err != nil {
		return err
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+authToken)
	req.Header.Set("X-Device-Public-Key", publicKey)

	resp, err := client.Do(req)
	if err != nil {
		return err
	}

	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("heartbeat failed with error : %s", resp.Status)
	}

	return nil
}

func loginToServer(serverUrl, email, password string) (tokenResponse, error) {
	var none tokenResponse
	payload, err := json.Marshal(map[string]string{
		"email":    email,
		"password": password,
	})

	if err != nil {
		return none, err
	}

	resp, err := http.Post(serverUrl+"/api/login", "application/json", bytes.NewReader(payload))
	if err != nil {
		return none, err
	}

	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return none, fmt.Errorf("login failed with status %s", resp.Status)
	}

	var result tokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return none, err
	}
	if result.Token == "" {
		return none, fmt.Errorf("response does not contain token")
	}
	return result, nil
}

func cgnatNet() *net.IPNet {
	_, n, _ := net.ParseCIDR("100.64.0.0/10")
	return n
}

// logPeerOnce logs a peer's path only when it changes.
func logPeerOnce(hexKey, mode, dest string) {
	v := mode + ":" + dest
	if prev, ok := lastPeerMode.Load(hexKey); ok && prev.(string) == v {
		return
	}
	lastPeerMode.Store(hexKey, v)
	short := hexKey
	if len(short) > 8 {
		short = short[:8]
	}
	log.Printf("PEER CONNECT (%s): %s -> %s", mode, short, dest)
}

func getLocalIPs() ([]Endpoint, error) {
	endpoints := hostCandidates()
	if len(endpoints) == 0 {
		log.Println("WARNING: No local endpoints found! Client will be invisible to peers.")
	}
	return endpoints, nil
}

// peerEndpoint is the WireGuard endpoint to use for a peer: its proven direct
// address, or its own key, which HybridBind routes through the relay.
func peerEndpoint(b *vpn.HybridBind, key [32]byte) string {
	hexKey := hex.EncodeToString(key[:])
	if addr, ok := b.DirectPath(key); ok {
		logPeerOnce(hexKey, "UDP", addr.String())
		return addr.String()
	}
	logPeerOnce(hexKey, "RELAY", "relay")
	return hexKey
}

// HealthMonitor moves each peer between its direct path and the relay. It
// reapplies every time because WireGuard follows whichever way a packet came.
func HealthMonitor(ctx context.Context, b *vpn.HybridBind) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for ticks := 0; ; ticks++ {
		select {
		case <-ticker.C:
			snapshotMu.RLock()
			peers := append([]PeerInfo(nil), lastPeers...)
			snapshotMu.RUnlock()
			var conf strings.Builder
			for _, p := range peers {
				key, err := wgtypes.ParseKey(p.PublicKey)
				if err != nil || p.PublicKey == pubKeyStr {
					continue
				}
				// update_only: never re-add a peer the poll loop dropped
				fmt.Fprintf(&conf, "public_key=%s\nupdate_only=true\nendpoint=%s\n", hexKey(key), peerEndpoint(b, [32]byte(key)))
			}
			if conf.Len() > 0 {
				if err := WgDevice.IpcSet(conf.String()); err != nil {
					log.Printf("failed to set peer paths: %v", err)
				}
			}
			if ticks%2 == 0 {
				publishSnapshot(b)
			}
		case <-ctx.Done():
			log.Println("stopping the health monitor")
			return
		}
	}
}
