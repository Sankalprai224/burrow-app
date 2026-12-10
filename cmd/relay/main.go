package main

import (
	"crypto/ed25519"
	"crypto/subtle"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"

	"burrow/internal/relaytoken"
	"burrow/internal/udprelay"
)

const (
	KeySize   = 32
	writeWait = 10 * time.Second
	pongWait  = 60 * time.Second
	pingWait  = (pongWait * 9) / 10

	// Frames queued longer than this are dropped: stale live traffic is worthless
	// and delivering it late only adds latency.
	maxQueueAge = 100 * time.Millisecond
	// Max unsent bytes the kernel may queue per client socket.
	unsentLowat = 16 * 1024

	// A WireGuard datagram plus the 32-byte key is under 1.6 KB. Anything larger
	// is not ours, and gorilla has NO default read limit (one huge frame would
	// otherwise be buffered whole).
	maxWSMessage = 2048
	// A client must complete registration quickly or be dropped.
	defaultRegisterDeadline = 5 * time.Second

	maxConnsTotal = 2000
	maxConnsPerIP = 20
)

// registerDeadline is a variable so tests can shorten it.
var registerDeadline = defaultRegisterDeadline

var upgrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 4096,
	CheckOrigin: func(r *http.Request) bool {
		return true // non-browser clients; authentication is by token, not origin
	},
}

type queued struct {
	data []byte
	at   time.Time
}

type client struct {
	conn      *websocket.Conn
	send      chan queued
	key       string
	boundKey  *[32]byte // key the credential is bound to (token auth); nil for legacy
	exp       time.Time // credential expiry (token auth); zero for legacy
	ip        string
	onClose   func()
	closeOnce sync.Once
	quit      chan struct{}
}

// droppedPkts counts packets dropped on full per-client queues. It is logged
// once per interval instead of once per packet, because logging on the hot
// path slows forwarding exactly when the relay is already congested.
var droppedPkts atomic.Int64

var (
	clients = make(map[string]*client)
	// wsByID indexes WebSocket clients by their UDP-relay id so UDP peers can
	// reach them (guarded by mutex, like clients).
	wsByID = make(map[[8]byte]*client)
	mutex  = &sync.RWMutex{}

	// udpSrv is the UDP relay, nil when disabled.
	udpSrv *udprelay.Server
)

// relayConfig is how clients are allowed in.
type relayConfig struct {
	tokenPub  ed25519.PublicKey // verifies per-device tokens; nil = tokens off
	legacyKey string            // shared key from ?auth=; "" = legacy off

	connsTotal atomic.Int64
	connsMu    sync.Mutex
	connsPerIP map[string]int
}

func newRelayConfig() *relayConfig { return &relayConfig{connsPerIP: make(map[string]int)} }

func keyArray(s string) (k [32]byte) {
	copy(k[:], s)
	return
}

// enqueue puts msg on dest's send queue; when full the OLDEST packet is dropped.
func enqueue(dest *client, msg []byte) {
	select {
	case dest.send <- queued{msg, time.Now()}:
	case <-dest.quit:
	default:
		select {
		case <-dest.send:
		default:
		}
		droppedPkts.Add(1)
		select {
		case dest.send <- queued{msg, time.Now()}:
		default:
		}
	}
}

func (c *client) writePump() {
	ticker := time.NewTicker(pingWait)
	defer func() {
		ticker.Stop()
		c.Cleanup()
	}()

	for {
		select {
		case q := <-c.send:
			if time.Since(q.at) > maxQueueAge {
				droppedPkts.Add(1)
				continue
			}
			message := q.data

			c.conn.SetWriteDeadline(time.Now().Add(writeWait))

			err := c.conn.WriteMessage(websocket.BinaryMessage, message)
			if err != nil {
				return
			}
		case <-ticker.C:
			// A token-authenticated connection ends when its token does; the
			// client reconnects with a fresh one. This is what makes revoking a
			// device (or a leaked token) take effect within minutes.
			if !c.exp.IsZero() && time.Now().After(c.exp) {
				return
			}
			c.conn.SetWriteDeadline(time.Now().Add(writeWait))
			err := c.conn.WriteMessage(websocket.PingMessage, nil)
			if err != nil {
				return
			}
		case <-c.quit:
			c.conn.WriteMessage(websocket.CloseMessage, []byte{})
			return
		}

	}
}

func (c *client) readPump() {
	defer c.Cleanup()

	// registration must happen promptly
	c.conn.SetReadDeadline(time.Now().Add(registerDeadline))

	c.conn.SetPongHandler(func(appdata string) error {
		c.conn.SetReadDeadline(time.Now().Add(pongWait))
		return nil
	})

	_, KeyMsg, err := c.conn.ReadMessage()
	if err != nil || len(KeyMsg) != 32 {
		return
	}
	// A token is bound to one device key: it may only register that key.
	if c.boundKey != nil && subtle.ConstantTimeCompare(KeyMsg, c.boundKey[:]) != 1 {
		log.Printf("rejected: token for %x tried to register a different key (from %s)", c.boundKey[:4], c.ip)
		return
	}
	c.key = string(KeyMsg)
	c.conn.SetReadDeadline(time.Now().Add(pongWait))

	mutex.Lock()
	clients[c.key] = c
	wsByID[udprelay.ID(keyArray(c.key))] = c
	mutex.Unlock()

	for {
		_, packet, err := c.conn.ReadMessage()
		if err != nil {
			break
		}

		if len(packet) < KeySize {
			continue
		}

		destKey := string(packet[:KeySize])
		payload := packet[KeySize:]

		mutex.RLock()
		destClient, exists := clients[destKey]
		mutex.RUnlock()

		if exists {
			forwardMessage := append([]byte(c.key), payload...)
			enqueue(destClient, forwardMessage)
		} else if udpSrv != nil {
			// destination may be connected over the UDP relay instead
			udpSrv.DeliverFromWS(keyArray(destKey), keyArray(c.key), payload)
		}
	}
}

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

// authenticate returns the key/expiry the credential is bound to (token auth) or
// nil/zero for the legacy shared key. ok is false when nothing valid was given.
func (cfg *relayConfig) authenticate(r *http.Request) (bound *[32]byte, exp time.Time, ok bool) {
	if cfg.tokenPub != nil {
		if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
			tok, err := relaytoken.Decode(strings.TrimPrefix(h, "Bearer "))
			if err == nil {
				if key, e, err := relaytoken.Verify(cfg.tokenPub, tok, time.Now()); err == nil {
					return &key, e, true
				}
			}
			return nil, time.Time{}, false // a presented token must be valid; no fallback
		}
	}
	if cfg.legacyKey != "" {
		got := r.URL.Query().Get("auth")
		if subtle.ConstantTimeCompare([]byte(got), []byte(cfg.legacyKey)) == 1 {
			return nil, time.Time{}, true
		}
	}
	return nil, time.Time{}, false
}

func (cfg *relayConfig) acquire(ip string) bool {
	cfg.connsMu.Lock()
	defer cfg.connsMu.Unlock()
	if cfg.connsTotal.Load() >= maxConnsTotal || cfg.connsPerIP[ip] >= maxConnsPerIP {
		return false
	}
	cfg.connsPerIP[ip]++
	cfg.connsTotal.Add(1)
	return true
}

func (cfg *relayConfig) release(ip string) {
	cfg.connsMu.Lock()
	defer cfg.connsMu.Unlock()
	if cfg.connsPerIP[ip] > 0 {
		cfg.connsPerIP[ip]--
		if cfg.connsPerIP[ip] == 0 {
			delete(cfg.connsPerIP, ip)
		}
	}
	cfg.connsTotal.Add(-1)
}

func (cfg *relayConfig) wsHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r)
		bound, exp, ok := cfg.authenticate(r)
		if !ok {
			// deliberately uniform: do not reveal whether a token or key was close
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if !cfg.acquire(ip) {
			http.Error(w, "too many connections", http.StatusServiceUnavailable)
			return
		}

		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			cfg.release(ip)
			return
		}
		conn.SetReadLimit(maxWSMessage)
		limitUnsent(conn, unsentLowat)

		c := &client{
			conn:     conn,
			send:     make(chan queued, 256),
			quit:     make(chan struct{}),
			boundKey: bound,
			exp:      exp,
			ip:       ip,
			onClose:  func() { cfg.release(ip) },
		}

		go c.writePump()
		go c.readPump()
	}
}

func (c *client) Cleanup() {
	c.closeOnce.Do(func() {
		if c.key != "" {
			mutex.Lock()
			if clients[c.key] == c {
				delete(clients, c.key)
				delete(wsByID, udprelay.ID(keyArray(c.key)))
			}
			mutex.Unlock()
		}
		c.conn.Close()
		close(c.quit)
		if c.onClose != nil {
			c.onClose()
		}
	})
}

func loadConfig() (*relayConfig, error) {
	cfg := newRelayConfig()
	if v := strings.TrimSpace(os.Getenv("RELAY_TOKEN_PUBKEY")); v != "" {
		pub, err := relaytoken.ParsePublicKey(v)
		if err != nil {
			return nil, fmt.Errorf("RELAY_TOKEN_PUBKEY: %w", err)
		}
		cfg.tokenPub = pub
	}
	legacy := os.Getenv("DERP_AUTH_KEY")
	switch {
	case cfg.tokenPub == nil && legacy == "":
		return nil, fmt.Errorf("set RELAY_TOKEN_PUBKEY (recommended) or DERP_AUTH_KEY")
	case cfg.tokenPub == nil:
		cfg.legacyKey = legacy // legacy-only deployment, as before
	case os.Getenv("RELAY_ALLOW_LEGACY_KEY") == "1":
		cfg.legacyKey = legacy // migration window: both accepted
	}
	return cfg, nil
}

func main() {
	cfg, err := loadConfig()
	if err != nil {
		log.Fatal(err)
	}
	switch {
	case cfg.tokenPub != nil && cfg.legacyKey != "":
		log.Println("auth: per-device tokens AND the legacy shared key (migration mode - turn the legacy key off when clients are updated)")
	case cfg.tokenPub != nil:
		log.Println("auth: per-device tokens only")
	default:
		log.Println("auth: LEGACY shared key only - set RELAY_TOKEN_PUBKEY to enable per-device tokens")
	}

	go func() {
		for range time.Tick(10 * time.Second) {
			if n := droppedPkts.Swap(0); n > 0 {
				log.Printf("relay dropped %d packets in last 10s (client queues full)", n)
			}
		}
	}()

	if os.Getenv("RELAY_UDP") != "0" {
		listen := os.Getenv("RELAY_UDP_ADDR")
		if listen == "" {
			listen = ":8443"
		}
		us, err := udprelay.NewServer(listen, cfg.legacyKey)
		if err != nil {
			log.Printf("udp relay disabled: %v", err)
		} else {
			udpSrv = us
			if cfg.tokenPub != nil {
				pub := cfg.tokenPub
				us.VerifyToken = func(tok []byte, now time.Time) ([32]byte, time.Time, error) {
					return relaytoken.Verify(pub, tok, now)
				}
			}
			// UDP peer -> WebSocket client
			us.ToWS = func(dstID [8]byte, srcKey [32]byte, payload []byte) bool {
				mutex.RLock()
				dc := wsByID[dstID]
				mutex.RUnlock()
				if dc == nil {
					return false
				}
				msg := make([]byte, 0, KeySize+len(payload))
				msg = append(msg, srcKey[:]...)
				msg = append(msg, payload...)
				enqueue(dc, msg)
				return true
			}
			if os.Getenv("RELAY_BWPROBE") != "0" {
				us.EnableProbe() // bandwidth-probe responder on the same UDP port
			}
			go us.Serve()
			fmt.Printf("udp relay listening on %s\n", us.Addr())
		}
	}

	http.HandleFunc("/derp", cfg.wsHandler())
	fmt.Println("derp server running on wss://localhost:8443/derp")
	srv := &http.Server{
		Addr:              ":8443",
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	log.Fatal(srv.ListenAndServeTLS("cert.pem", "key.pem"))
}
