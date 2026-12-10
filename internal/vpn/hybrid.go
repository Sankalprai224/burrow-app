package vpn

import (
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"golang.zx2c4.com/wireguard/conn"
)

const Stunbyte uint32 = 0x2112A442

const (
	rxChanSize   = 8192
	wsTxChanSize = 256
	udpSocketBuf = 4 * 1024 * 1024
	wsIOBuf      = 256 * 1024
	wsWriteWait  = 3 * time.Second
	// A relay frame older than this is useless for live video/games; dropping it
	// bounds queueing delay instead of delivering it seconds late.
	relayMaxAge = 100 * time.Millisecond
	// Max unsent bytes the kernel may hold on the relay TCP socket (Linux).
	relayUnsentLowat = 16 * 1024
)

var pktPool = sync.Pool{
	New: func() any {
		b := make([]byte, 2048)
		return &b
	},
}

func getPkt(n int) []byte {
	p := pktPool.Get().(*[]byte)
	buf := *p
	if cap(buf) < n {
		return make([]byte, n)
	}
	return buf[:n]
}

func putPkt(buf []byte) {
	if buf == nil || cap(buf) == 0 || cap(buf) > 8192 {
		return
	}
	b := buf[:cap(buf)]
	pktPool.Put(&b)
}

type HybridBind struct {
	udpConn       *net.UDPConn
	wsConn        *websocket.Conn
	wsLock        sync.Mutex
	rxChan        chan Packet
	wsTxChan      chan relayFrame
	wsCtrlChan    chan []byte // WireGuard handshake/keepalive: sent first, never aged out
	ControlChan   chan Packet
	StunRxChan    chan Packet
	lastPongs     map[string]time.Time
	pongLock      sync.Mutex
	hexCache      map[[32]byte]string
	hexLock       sync.Mutex
	myPubKey      [32]byte
	relayOnly     atomic.Bool
	txDirectBytes atomic.Int64
	txRelayBytes  atomic.Int64
	privateKey    *[32]byte
	paths         *pathManager
	ownAddrs      atomic.Value // []netip.AddrPort
	relayURL      string
	ur            *udpRelay    // UDP relay path; nil when disabled
	relayToken    atomic.Value // string: per-device relay credential from the control server
	rxDropCount   int64
	txDropCount   int64
	eg            egressLimiter // optional egress rate limit (see egress.go)

	closeChan chan struct{}
	isClosed  bool
	mu        sync.Mutex

	// shutdownCh is closed only by Shutdown(). wireguard-go calls Close() then
	// Open() whenever the device comes up, so goroutines that must outlive that
	// cycle (relay writer/reader, control loop) wait on this, not closeChan.
	shutdownCh   chan struct{}
	shutdownOnce sync.Once
}

type relayFrame struct {
	buf []byte
	at  time.Time
}

type Packet struct {
	Data     []byte
	Endpoint conn.Endpoint
	pooled   bool
}

// Option configures a HybridBind.
type Option func(*HybridBind)

// WithRelayToken supplies the per-device relay credential issued by the control
// server, so the very first relay connection already authenticates.
func WithRelayToken(tok string) Option { return func(b *HybridBind) { b.SetRelayToken(tok) } }

// SetRelayToken installs a fresh relay credential. Reconnects and UDP
// re-registrations use the latest one. Safe to call concurrently.
func (b *HybridBind) SetRelayToken(tok string) {
	if tok != "" {
		b.relayToken.Store(tok)
	}
}

func (b *HybridBind) relayTokenStr() string {
	if v, ok := b.relayToken.Load().(string); ok {
		return v
	}
	return ""
}

func NewHybridBind(listenPort int, relayURL string, myPubKey string, opts ...Option) (*HybridBind, error) {
	b := &HybridBind{
		rxChan:      make(chan Packet, rxChanSize),
		wsTxChan:    make(chan relayFrame, wsTxChanSize),
		wsCtrlChan:  make(chan []byte, 64),
		ControlChan: make(chan Packet, 1024),
		StunRxChan:  make(chan Packet, 1024),
		lastPongs:   make(map[string]time.Time),
		hexCache:    make(map[[32]byte]string),
		closeChan:   make(chan struct{}),
		shutdownCh:  make(chan struct{}),
		relayURL:    relayURL,
	}
	for _, o := range opts {
		o(b)
	}

	addr, _ := net.ResolveUDPAddr("udp", fmt.Sprintf(":%d", listenPort))
	udp, err := net.ListenUDP("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("failed to bind UDP: %w", err)
	}
	_ = udp.SetReadBuffer(udpSocketBuf)
	_ = udp.SetWriteBuffer(udpSocketBuf)
	b.udpConn = udp

	keyBytes, hexErr := hex.DecodeString(myPubKey)
	if hexErr != nil {
		b.udpConn.Close()
		return nil, fmt.Errorf("invalid myPubKey hex: %w", hexErr)
	}
	if len(keyBytes) != 32 {
		b.udpConn.Close()
		return nil, fmt.Errorf("myPubKey must be exactly 32 bytes, got %d", len(keyBytes))
	}
	b.myPubKey = [32]byte(keyBytes)

	if err := b.connectWS(); err != nil {
		fmt.Printf("Warning: Could not connect to Relay: %v. Will retry in background.\n", err)
	}

	b.initUDPRelay()
	b.startPaths()
	go b.readUDP()
	go b.readWS()
	go b.writeWSLoop()
	return b, nil
}

func (b *HybridBind) closed() bool {
	select {
	case <-b.shutdownCh:
		return true
	default:
		return false
	}
}

func (b *HybridBind) connectWS() error {
	if b.relayURL == "" {
		return fmt.Errorf("no relay URL")
	}
	dialer := websocket.Dialer{
		TLSClientConfig:  &tls.Config{MinVersion: tls.VersionTLS12},
		ReadBufferSize:   wsIOBuf,
		WriteBufferSize:  wsIOBuf,
		HandshakeTimeout: 8 * time.Second,
	}
	var hdr http.Header
	if tok := b.relayTokenStr(); tok != "" {
		hdr = http.Header{"Authorization": []string{"Bearer " + tok}}
	}
	ws, _, err := dialer.Dial(b.relayURL, hdr)
	if err != nil {
		return err
	}
	enableNoDelay(ws.NetConn())
	if err := ws.WriteMessage(websocket.BinaryMessage, b.myPubKey[:]); err != nil {
		ws.Close()
		return err
	}
	b.wsLock.Lock()
	old := b.wsConn
	b.wsConn = ws
	b.wsLock.Unlock()
	if old != nil {
		_ = old.Close()
	}
	fmt.Println("Relay WebSocket connected")
	return nil
}

func enableNoDelay(c net.Conn) {
	if c == nil {
		return
	}
	if tc, ok := c.(*net.TCPConn); ok {
		// Leave TCP buffers to OS autotuning: a fixed multi-MB buffer holds
		// seconds of stale video on a congested relay path (bufferbloat).
		_ = tc.SetNoDelay(true)
		limitUnsent(tc, relayUnsentLowat)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
		return
	}
	if tc, ok := c.(interface{ NetConn() net.Conn }); ok {
		enableNoDelay(tc.NetConn())
	}
}

func (b *HybridBind) RunControlLoop() {
	for {
		select {
		case <-b.shutdownCh:
			return
		case pkt, ok := <-b.ControlChan:
			if !ok {
				return
			}

			if VerifyStun(pkt.Data) {
				select {
				case b.StunRxChan <- pkt:
				default:
				}
			}
		}
	}
}

func (b *HybridBind) readUDP() {
	buf := make([]byte, 2048)
	for {
		n, addr, err := b.udpConn.ReadFromUDP(buf)
		if err != nil {
			break
		}
		if b.ur != nil && addr.Port == b.ur.addr.Port && addr.IP.Equal(b.ur.addr.IP) {
			b.handleRelayUDP(buf[:n])
			continue
		}
		if isDisco(buf[:n]) {
			b.handleDisco(buf[:n], addr.AddrPort())
			continue
		}
		// STUN success replies start with 0x01, which also passes VerifyWgpkt,
		// so rule out STUN first or the srflx lookup never completes.
		if !VerifyStun(buf[:n]) && VerifyWgpkt(buf[:n]) {
			pkt := getPkt(n)
			copy(pkt, buf[:n])
			select {
			case b.rxChan <- Packet{Data: pkt, Endpoint: &UDPEndpoint{Addr: addr}, pooled: true}:
			default:
				putPkt(pkt)
				atomic.AddInt64(&b.rxDropCount, 1)
			}
		} else {
			pkt := make([]byte, n)
			copy(pkt, buf[:n])
			select {
			case b.ControlChan <- Packet{Data: pkt, Endpoint: &UDPEndpoint{Addr: addr}}:
			default:
			}
		}
	}
}

func (b *HybridBind) readWS() {
	backoff := time.Second
	for {
		if b.closed() {
			return
		}
		b.wsLock.Lock()
		ws := b.wsConn
		b.wsLock.Unlock()
		if ws == nil {
			if err := b.connectWS(); err != nil {
				time.Sleep(backoff)
				if backoff < 8*time.Second {
					backoff *= 2
				}
				continue
			}
			backoff = time.Second
			continue
		}

		_, msg, err := ws.ReadMessage()
		if err != nil {
			if b.closed() {
				return
			}
			b.wsLock.Lock()
			if b.wsConn == ws {
				b.wsConn = nil
			}
			b.wsLock.Unlock()
			_ = ws.Close()
			time.Sleep(400 * time.Millisecond)
			continue
		}
		if len(msg) <= 32 {
			continue
		}
		if isDisco(msg[32:]) {
			b.handleDisco(msg[32:], netip.AddrPort{})
			continue
		}
		var key [32]byte
		copy(key[:], msg[:32])
		data := getPkt(len(msg) - 32)
		copy(data, msg[32:])

		hexKey := b.peerHex(key)
		b.pongLock.Lock()
		if t, ok := b.lastPongs[hexKey]; !ok || time.Since(t) > time.Second {
			b.lastPongs[hexKey] = time.Now()
		}
		b.pongLock.Unlock()

		select {
		case b.rxChan <- Packet{Data: data, Endpoint: &RelayEndpoint{Key: key}, pooled: true}:
		default:
			putPkt(data)
			atomic.AddInt64(&b.rxDropCount, 1)
		}
	}
}

// isControlPacket reports whether a WireGuard packet is protocol control rather
// than bulk data: handshake initiation/response/cookie (types 1-3) and empty
// keepalives (a 32-byte transport message). Dropping these as "stale" under
// overload would make WireGuard re-handshake and stall the tunnel for seconds.
func isControlPacket(pkt []byte) bool {
	if len(pkt) == 0 {
		return false
	}
	return (pkt[0] >= 1 && pkt[0] <= 3) || len(pkt) <= 32
}

func (b *HybridBind) writeWSLoop() {
	for {
		var frame []byte
		// Control frames always go first and are never aged out.
		select {
		case frame = <-b.wsCtrlChan:
		default:
			select {
			case <-b.shutdownCh:
				return
			case frame = <-b.wsCtrlChan:
			case f := <-b.wsTxChan:
				if time.Since(f.at) > relayMaxAge {
					putPkt(f.buf)
					atomic.AddInt64(&b.txDropCount, 1)
					continue
				}
				frame = f.buf
			}
		}
		b.writeRelayFrame(frame)
	}
}

func (b *HybridBind) writeRelayFrame(frame []byte) {
	b.wsLock.Lock()
	ws := b.wsConn
	b.wsLock.Unlock()
	if ws == nil {
		putPkt(frame)
		return
	}
	_ = ws.SetWriteDeadline(time.Now().Add(wsWriteWait))
	err := ws.WriteMessage(websocket.BinaryMessage, frame)
	putPkt(frame)
	if err != nil {
		b.wsLock.Lock()
		if b.wsConn == ws {
			b.wsConn = nil
		}
		b.wsLock.Unlock()
		_ = ws.Close()
	}
}

func (b *HybridBind) peerHex(key [32]byte) string {
	b.hexLock.Lock()
	defer b.hexLock.Unlock()
	if s, ok := b.hexCache[key]; ok {
		return s
	}
	s := hex.EncodeToString(key[:])
	b.hexCache[key] = s
	return s
}

func (b *HybridBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	if addr, err := net.ResolveUDPAddr("udp", s); err == nil && addr.Port != 0 {
		return &UDPEndpoint{Addr: addr}, nil
	}

	keyBytes, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("invalid endpoint: %v", err)
	}
	if len(keyBytes) != 32 {
		return nil, fmt.Errorf("invalid key length: %d", len(keyBytes))
	}
	var key [32]byte
	copy(key[:], keyBytes)
	return &RelayEndpoint{Key: key}, nil
}

func (b *HybridBind) Send(packets [][]byte, ep conn.Endpoint) error {
	if udpEp, ok := ep.(*UDPEndpoint); ok {
		if relayed, forced := b.redirect(udpEp.Addr); forced {
			return b.Send(packets, relayed)
		}
		var fail int
		for _, pkt := range packets {
			if !b.eg.allow(len(pkt)) {
				continue
			}
			if _, err := b.udpConn.WriteToUDP(pkt, udpEp.Addr); err != nil {
				fail++
			} else {
				b.txDirectBytes.Add(int64(len(pkt)))
			}
		}
		if fail > 0 {
			return fmt.Errorf("udp send had %d failures", fail)
		}
		return nil
	}
	if relayEp, ok := ep.(*RelayEndpoint); ok {
		for _, pkt := range packets {
			if !isDisco(pkt) {
				b.txRelayBytes.Add(int64(len(pkt)))
			}
		}
		if b.udpRelayUp() {
			for _, pkt := range packets {
				if b.eg.allow(len(pkt)) {
					b.sendUDPRelay(relayEp.Key, pkt)
				}
			}
			return nil
		}
		for _, pkt := range packets {
			if !b.eg.allow(len(pkt)) {
				continue
			}
			frame := getPkt(32 + len(pkt))
			copy(frame[:32], relayEp.Key[:])
			copy(frame[32:], pkt)
			if isControlPacket(pkt) {
				select {
				case b.wsCtrlChan <- frame:
				default:
					putPkt(frame)
					atomic.AddInt64(&b.txDropCount, 1)
				}
				continue
			}
			b.queueRelayFrame(frame)
		}
		return nil
	}

	return fmt.Errorf("unknown endpoint type: %T", ep)
}

// queueRelayFrame enqueues a frame for the relay writer. When the queue is
// full the OLDEST frame is dropped, not the new one: for live video a stale
// packet is worthless and keeping the queue short bounds latency.
func (b *HybridBind) queueRelayFrame(frame []byte) {
	for i := 0; i < 2; i++ {
		select {
		case b.wsTxChan <- relayFrame{buf: frame, at: time.Now()}:
			return
		default:
		}
		select {
		case old := <-b.wsTxChan:
			putPkt(old.buf)
			atomic.AddInt64(&b.txDropCount, 1)
		default:
		}
	}
	putPkt(frame)
	atomic.AddInt64(&b.txDropCount, 1)
}

func (b *HybridBind) Receive(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	select {
	case <-b.closeChan:
		return 0, errors.New("closed")
	case p, ok := <-b.rxChan:
		if !ok {
			return 0, errors.New("closed")
		}
		n := copy(packets[0], p.Data)
		sizes[0] = n
		eps[0] = p.Endpoint
		if p.pooled {
			putPkt(p.Data)
		}
		return 1, nil
	}
}

func (b *HybridBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	if b.isClosed {
		b.closeChan = make(chan struct{})
		b.isClosed = false
	}
	b.mu.Unlock()
	return []conn.ReceiveFunc{b.Receive}, uint16(b.udpConn.LocalAddr().(*net.UDPAddr).Port), nil
}
func (b *HybridBind) BatchSize() int { return 1 }
func (b *HybridBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.isClosed {
		close(b.closeChan)
		b.isClosed = true
	}
	return nil
}

func (b *HybridBind) Shutdown() {
	b.shutdownOnce.Do(func() { close(b.shutdownCh) })
	b.Close()
	if b.udpConn != nil {
		b.udpConn.Close()
	}
	b.wsLock.Lock()
	if b.wsConn != nil {
		b.wsConn.Close()
		b.wsConn = nil
	}
	b.wsLock.Unlock()
}
func (b *HybridBind) SetMark(uint32) error { return nil }

type UDPEndpoint struct{ Addr *net.UDPAddr }

func (e *UDPEndpoint) DstToString() string { return e.Addr.String() }
func (e *UDPEndpoint) DstIP() netip.Addr {
	addr, _ := netip.AddrFromSlice(e.Addr.IP)
	return addr
}
func (e *UDPEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }
func (e *UDPEndpoint) SrcToString() string { return "" }
func (e *UDPEndpoint) ClearSrc()           {}
func (e *UDPEndpoint) DstToBytes() []byte  { return e.Addr.IP }

type RelayEndpoint struct{ Key [32]byte }

func (e *RelayEndpoint) DstToString() string { return hex.EncodeToString(e.Key[:]) }
func (e *RelayEndpoint) DstIP() netip.Addr   { return netip.Addr{} }
func (e *RelayEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }
func (e *RelayEndpoint) SrcToString() string { return "relay" }
func (e *RelayEndpoint) ClearSrc()           {}
func (e *RelayEndpoint) DstToBytes() []byte  { return e.Key[:] }

func (b *HybridBind) SendRaw(data []byte, addr *net.UDPAddr) error {
	_, err := b.udpConn.WriteToUDP(data, addr)
	return err
}

func VerifyWgpkt(pkt []byte) bool {
	if len(pkt) < 1 {
		return false
	}
	return pkt[0] >= 1 && pkt[0] <= 4
}

func VerifyStun(pkt []byte) bool {
	if len(pkt) < 8 {
		return false
	}
	magicBytes := pkt[4:8]
	magic := binary.BigEndian.Uint32(magicBytes)
	return magic == Stunbyte
}

func (b *HybridBind) RelayConnected() bool {
	if b.udpRelayUp() {
		return true
	}
	b.wsLock.Lock()
	defer b.wsLock.Unlock()
	return b.wsConn != nil
}

func (b *HybridBind) LastPong(peerKeyHex string) time.Time {
	b.pongLock.Lock()
	defer b.pongLock.Unlock()
	return b.lastPongs[peerKeyHex]
}

func (b *HybridBind) SnapshotPongs() map[string]time.Time {
	b.pongLock.Lock()
	defer b.pongLock.Unlock()
	out := make(map[string]time.Time, len(b.lastPongs))
	for k, v := range b.lastPongs {
		out[k] = v
	}
	return out
}
