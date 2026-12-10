// Package udprelay is the UDP data-path relay for Burrow.
//
// The WebSocket relay carries WireGuard packets over one TCP stream, so a single
// lost segment stalls everything behind it and an overloaded path turns into
// seconds of delay. This relay forwards the same (already encrypted) WireGuard
// datagrams over UDP: an overloaded path loses packets instead of delaying them.
//
// Wire format, one UDP datagram each:
//
//	HELLO      01 | pubkey(32)                                client -> relay
//	CHALLENGE  02 | cookie(16)                                relay  -> client
//	AUTH       03 | pubkey(32) | cookie(16) | mac(16)         client -> relay  (legacy shared key)
//	AUTH2      06 | cookie(16) | relay token(105)             client -> relay  (per-device token)
//	OK         04 | id(8)                                     relay  -> client
//	ERR        05                                             relay  -> client (not registered / rejected)
//	DATA       10 | peerID(8) | wireguard packet              both ways (dst id in, src id out)
//	KEEPALIVE  11 | anything                                  client -> relay, echoed back
//
// With per-device tokens (see package relaytoken) the relay holds only a public
// key: it can verify but never mint credentials, a token is bound to a single
// WireGuard key, and the registration expires with the token. The shared-key
// AUTH is kept only for migration and is off unless a legacy key is configured.
//
// Registration is a challenge/response: the cookie is an HMAC of the client's
// source address (stateless, so a spoofed HELLO cannot make the relay hold state
// or amplify traffic), and the MAC proves knowledge of the shared relay key.
// Only AUTH can bind a key to an address, so a captured packet cannot be
// replayed from another address to hijack someone's traffic.
//
// peerID is the first 8 bytes of SHA-256(pubkey): both ends compute it, so the
// per-packet header is 9 bytes instead of the 32-byte key the WebSocket relay
// uses. That keeps a 1420-MTU WireGuard packet under a 1500-byte link MTU.
package udprelay

import (
	"burrow/internal/bwest"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"log"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	TypeHello     byte = 1
	TypeChallenge byte = 2
	TypeAuth      byte = 3
	TypeOK        byte = 4
	TypeErr       byte = 5
	TypeAuth2     byte = 6
	TypeData      byte = 0x10
	TypeKeepalive byte = 0x11

	HeaderLen = 9 // type + 8-byte peer id
	PeerTTL   = 60 * time.Second

	MaxPeers        = 20000 // registered devices held at once
	ctrlPerSecPerIP = 30    // HELLO/AUTH packets accepted per source IP per second
)

// ID is the 8-byte relay address of a WireGuard public key.
func ID(key [32]byte) [8]byte {
	h := sha256.Sum256(key[:])
	var id [8]byte
	copy(id[:], h[:8])
	return id
}

// MAC authenticates a registration: HMAC(authKey, label | pubkey | cookie)[:16].
func MAC(authKey []byte, key [32]byte, cookie []byte) []byte {
	m := hmac.New(sha256.New, authKey)
	m.Write([]byte("scale-udp-relay-v1"))
	m.Write(key[:])
	m.Write(cookie)
	return m.Sum(nil)[:16]
}

type peer struct {
	key  [32]byte
	id   [8]byte
	addr netip.AddrPort
	last atomic.Int64 // unix nanos
	exp  atomic.Int64 // unix nanos the registration ends (0 = legacy, no expiry)
}

func (p *peer) expired(now time.Time) bool {
	e := p.exp.Load()
	return e != 0 && now.UnixNano() > e
}

// Server is the UDP relay.
type Server struct {
	conn    *net.UDPConn
	authKey []byte
	secret  [32]byte

	mu     sync.RWMutex
	byID   map[[8]byte]*peer
	byAddr map[netip.AddrPort]*peer

	// ToWS, if set, is called when a DATA packet's destination is not a UDP
	// peer, so the caller can bridge it to a WebSocket-connected client. It must
	// copy payload if it keeps it.
	ToWS func(dstID [8]byte, srcKey [32]byte, payload []byte) bool

	// VerifyToken, if set, enables AUTH2. It returns the WireGuard key the token
	// is bound to and when the token expires.
	VerifyToken func(tok []byte, now time.Time) (key [32]byte, exp time.Time, err error)

	rlMu sync.Mutex
	rl   map[netip.Addr]*ctrlWindow

	probe   *bwest.Responder // bandwidth-probe responder; nil = probes are ignored
	probeCh chan probePkt

	forwarded, dropped, unregistered atomic.Int64
	done                             chan struct{}
}

type ctrlWindow struct {
	sec int64
	n   int
}

// allowCtrl is a per-source-IP limiter for the unauthenticated HELLO/AUTH
// packets, so the registration path cannot be used to burn CPU.
func (s *Server) allowCtrl(ip netip.Addr) bool {
	now := time.Now().Unix()
	s.rlMu.Lock()
	defer s.rlMu.Unlock()
	w := s.rl[ip]
	if w == nil {
		w = &ctrlWindow{sec: now}
		s.rl[ip] = w
	}
	if w.sec != now {
		w.sec, w.n = now, 0
	}
	w.n++
	return w.n <= ctrlPerSecPerIP
}

// NewServer listens on listen (e.g. ":8443"). An empty authKey disables the
// legacy shared-key registration entirely.
func NewServer(listen, authKey string) (*Server, error) {
	addr, err := net.ResolveUDPAddr("udp", listen)
	if err != nil {
		return nil, err
	}
	c, err := net.ListenUDP("udp", addr)
	if err != nil {
		return nil, err
	}
	_ = c.SetReadBuffer(4 << 20)
	_ = c.SetWriteBuffer(4 << 20)
	s := &Server{
		conn:    c,
		authKey: []byte(authKey),
		byID:    make(map[[8]byte]*peer),
		byAddr:  make(map[netip.AddrPort]*peer),
		rl:      make(map[netip.Addr]*ctrlWindow),
		done:    make(chan struct{}),
	}
	if _, err := rand.Read(s.secret[:]); err != nil {
		c.Close()
		return nil, err
	}
	return s, nil
}

// Addr is the bound local address.
func (s *Server) Addr() *net.UDPAddr { return s.conn.LocalAddr().(*net.UDPAddr) }

func (s *Server) Close() {
	select {
	case <-s.done:
	default:
		close(s.done)
	}
	s.conn.Close()
}

func (s *Server) cookie(ap netip.AddrPort, slot int64) []byte {
	m := hmac.New(sha256.New, s.secret[:])
	b, _ := ap.MarshalBinary()
	m.Write(b)
	var sl [8]byte
	binary.BigEndian.PutUint64(sl[:], uint64(slot))
	m.Write(sl[:])
	return m.Sum(nil)[:16]
}

func cookieSlot() int64 { return time.Now().Unix() / 30 }

// Serve reads packets until Close. It blocks.
func (s *Server) Serve() {
	go s.janitor()
	buf := make([]byte, 4096)
	for {
		n, ap, err := s.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			select {
			case <-s.done:
				return
			default:
				continue
			}
		}
		if n < 1 {
			continue
		}
		ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		// Bandwidth-probe packets start with 0x53 0x42 ("SB"). Relay message
		// types are 1-6, 0x10 and 0x11, so the first byte never collides.
		if n >= 2 && buf[0] == probeMagic0 && buf[1] == probeMagic1 {
			s.onProbe(buf[:n], ap)
			continue
		}
		switch buf[0] {
		case TypeData:
			s.onData(buf[:n], ap)
		case TypeKeepalive:
			s.onKeepalive(buf[:n], ap)
		case TypeHello:
			if s.allowCtrl(ap.Addr()) {
				s.onHello(buf[:n], ap)
			}
		case TypeAuth:
			if s.allowCtrl(ap.Addr()) {
				s.onAuth(buf[:n], ap)
			}
		case TypeAuth2:
			if s.allowCtrl(ap.Addr()) {
				s.onAuth2(buf[:n], ap)
			}
		}
	}
}

func (s *Server) send(b []byte, ap netip.AddrPort) { _, _ = s.conn.WriteToUDPAddrPort(b, ap) }

func (s *Server) onHello(b []byte, ap netip.AddrPort) {
	if len(b) != 1+32 {
		return
	}
	out := make([]byte, 0, 17)
	out = append(out, TypeChallenge)
	out = append(out, s.cookie(ap, cookieSlot())...)
	s.send(out, ap)
}

func (s *Server) onAuth(b []byte, ap netip.AddrPort) {
	if len(b) != 1+32+16+16 {
		return
	}
	if len(s.authKey) == 0 { // legacy shared key switched off
		s.send([]byte{TypeErr}, ap)
		return
	}
	var key [32]byte
	copy(key[:], b[1:33])
	cookie, mac := b[33:49], b[49:65]
	slot := cookieSlot()
	if !hmac.Equal(cookie, s.cookie(ap, slot)) && !hmac.Equal(cookie, s.cookie(ap, slot-1)) {
		s.send([]byte{TypeErr}, ap)
		return
	}
	if !hmac.Equal(mac, MAC(s.authKey, key, cookie)) {
		s.send([]byte{TypeErr}, ap)
		return
	}
	s.register(key, ap, time.Time{})
}

// register binds key to ap. exp zero means no expiry (legacy).
func (s *Server) register(key [32]byte, ap netip.AddrPort, exp time.Time) {
	id := ID(key)
	var expNanos int64
	if !exp.IsZero() {
		expNanos = exp.UnixNano()
	}

	s.mu.Lock()
	if ex := s.byID[id]; ex != nil {
		if ex.key != key { // 64-bit id collision: refuse rather than hijack
			s.mu.Unlock()
			s.send([]byte{TypeErr}, ap)
			return
		}
		delete(s.byAddr, ex.addr)
		ex.addr = ap
		ex.last.Store(time.Now().UnixNano())
		ex.exp.Store(expNanos)
		s.byAddr[ap] = ex
	} else {
		if len(s.byID) >= MaxPeers {
			s.mu.Unlock()
			s.send([]byte{TypeErr}, ap)
			return
		}
		p := &peer{key: key, id: id, addr: ap}
		p.last.Store(time.Now().UnixNano())
		p.exp.Store(expNanos)
		if old := s.byAddr[ap]; old != nil { // address reused by another key
			delete(s.byID, old.id)
		}
		s.byID[id] = p
		s.byAddr[ap] = p
	}
	s.mu.Unlock()

	out := make([]byte, 0, 9)
	out = append(out, TypeOK)
	out = append(out, id[:]...)
	s.send(out, ap)
}

func (s *Server) onAuth2(b []byte, ap netip.AddrPort) {
	const tokLen = 105
	if s.VerifyToken == nil || len(b) != 1+16+tokLen {
		s.send([]byte{TypeErr}, ap)
		return
	}
	cookie, tok := b[1:17], b[17:]
	slot := cookieSlot()
	if !hmac.Equal(cookie, s.cookie(ap, slot)) && !hmac.Equal(cookie, s.cookie(ap, slot-1)) {
		s.send([]byte{TypeErr}, ap)
		return
	}
	key, exp, err := s.VerifyToken(tok, time.Now())
	if err != nil {
		s.send([]byte{TypeErr}, ap)
		return
	}
	s.register(key, ap, exp)
}

func (s *Server) lookupAddr(ap netip.AddrPort) *peer {
	s.mu.RLock()
	p := s.byAddr[ap]
	s.mu.RUnlock()
	return p
}

func (s *Server) onKeepalive(b []byte, ap netip.AddrPort) {
	p := s.lookupAddr(ap)
	if p == nil {
		s.unregistered.Add(1)
		s.send([]byte{TypeErr}, ap)
		return
	}
	if p.expired(time.Now()) { // token ran out: make the client re-authenticate
		s.unregistered.Add(1)
		s.send([]byte{TypeErr}, ap)
		return
	}
	p.last.Store(time.Now().UnixNano())
	s.send(b, ap) // echo: lets the client confirm the path and measure RTT
}

func (s *Server) onData(b []byte, ap netip.AddrPort) {
	if len(b) <= HeaderLen {
		return
	}
	src := s.lookupAddr(ap)
	if src == nil {
		s.unregistered.Add(1)
		s.send([]byte{TypeErr}, ap)
		return
	}
	if src.expired(time.Now()) {
		s.unregistered.Add(1)
		s.send([]byte{TypeErr}, ap)
		return
	}
	src.last.Store(time.Now().UnixNano())

	var dstID [8]byte
	copy(dstID[:], b[1:9])
	s.mu.RLock()
	dst := s.byID[dstID]
	s.mu.RUnlock()

	if dst != nil {
		copy(b[1:9], src.id[:]) // header now names the sender
		s.send(b, dst.addr)
		s.forwarded.Add(1)
		return
	}
	if s.ToWS != nil && s.ToWS(dstID, src.key, b[HeaderLen:]) {
		s.forwarded.Add(1)
		return
	}
	s.dropped.Add(1)
}

// DeliverFromWS sends a packet from a WebSocket client to a UDP peer. It
// reports false when dstKey is not registered here.
func (s *Server) DeliverFromWS(dstKey, srcKey [32]byte, payload []byte) bool {
	s.mu.RLock()
	dst := s.byID[ID(dstKey)]
	s.mu.RUnlock()
	if dst == nil {
		return false
	}
	sid := ID(srcKey)
	frame := make([]byte, HeaderLen+len(payload))
	frame[0] = TypeData
	copy(frame[1:9], sid[:])
	copy(frame[HeaderLen:], payload)
	s.send(frame, dst.addr)
	s.forwarded.Add(1)
	return true
}

func (s *Server) janitor() {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	var lastLog [3]int64
	for {
		select {
		case <-s.done:
			return
		case <-t.C:
			cut := time.Now().Add(-PeerTTL).UnixNano()
			s.mu.Lock()
			for id, p := range s.byID {
				if p.last.Load() < cut || p.expired(time.Now()) {
					delete(s.byID, id)
					delete(s.byAddr, p.addr)
				}
			}
			peers := len(s.byID)
			s.mu.Unlock()
			s.rlMu.Lock()
			s.rl = make(map[netip.Addr]*ctrlWindow)
			s.rlMu.Unlock()
			cur := [3]int64{s.forwarded.Load(), s.dropped.Load(), s.unregistered.Load()}
			if cur != lastLog {
				log.Printf("udp relay: forwarded=%d dropped=%d from-unregistered=%d peers=%d", cur[0], cur[1], cur[2], peers)
				lastLog = cur
			}
		}
	}
}

const (
	probeMagic0 = 0x53
	probeMagic1 = 0x42
)

type probePkt struct {
	b  []byte
	ap netip.AddrPort
	at time.Time
}

// EnableProbe makes the relay answer bwest bandwidth probes (see package
// bwest) on its UDP port, so clients can measure the path to the relay. Call it
// before Serve. Probe packets are handled on their own goroutine through a
// bounded queue, so a flood of them can never delay relayed traffic; excess
// probe packets are dropped. The responder has its own abuse limits.
func (s *Server) EnableProbe() {
	if s.probe != nil {
		return
	}
	s.probe = bwest.NewResponder()
	s.probeCh = make(chan probePkt, 4096)
	go func() {
		for {
			select {
			case <-s.done:
				return
			case p := <-s.probeCh:
				ap := p.ap
				s.probe.Handle(p.b, net.UDPAddrFromAddrPort(ap), p.at, func(out []byte) { s.send(out, ap) })
			}
		}
	}()
}

func (s *Server) onProbe(b []byte, ap netip.AddrPort) {
	if s.probe == nil {
		return
	}
	cp := make([]byte, len(b))
	copy(cp, b)
	select {
	case s.probeCh <- probePkt{b: cp, ap: ap, at: time.Now()}:
	default:
	}
}
