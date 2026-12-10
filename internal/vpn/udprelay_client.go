package vpn

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"log"
	"net"
	"net/netip"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// UDP relay client. Wire format and rationale: see package internal/udprelay
// (constants are duplicated here so this package stays self-contained and is
// shared unchanged with the Windows client).
const (
	urHello     byte = 1
	urChallenge byte = 2
	urAuth      byte = 3
	urOK        byte = 4
	urErr       byte = 5
	urData      byte = 0x10
	urKeepalive byte = 0x11
	urAuth2     byte = 6 // token-based registration

	urTokenSize   = 105
	urReauthEvery = 8 * time.Minute // re-register before the token-bound registration lapses

	urHeader         = 9 // type + 8-byte peer id
	urKeepaliveEvery = 5
	urDeadAfter      = 15 * time.Second
)

type udpRelay struct {
	addr     *net.UDPAddr
	authKey  []byte
	up       atomic.Bool
	lastAuth atomic.Int64 // unix nanos of the last successful registration
	lastEcho atomic.Int64 // unix nanos of the last packet from the relay

	peersMu sync.RWMutex
	peers   map[[8]byte][32]byte // relay id -> public key
}

func relayID(key [32]byte) [8]byte {
	h := sha256.Sum256(key[:])
	var id [8]byte
	copy(id[:], h[:8])
	return id
}

func relayMAC(authKey []byte, key [32]byte, cookie []byte) []byte {
	m := hmac.New(sha256.New, authKey)
	m.Write([]byte("scale-udp-relay-v1"))
	m.Write(key[:])
	m.Write(cookie)
	return m.Sum(nil)[:16]
}

// initUDPRelay derives the UDP relay endpoint from the WebSocket relay URL
// (same host, same port number, auth key from ?auth=). Set BURROW_UDP_RELAY=0 to
// disable, BURROW_UDP_RELAY_PORT to use another port.
func (b *HybridBind) initUDPRelay() {
	if os.Getenv("BURROW_UDP_RELAY") == "0" || b.relayURL == "" {
		return
	}
	u, err := url.Parse(b.relayURL)
	if err != nil || u.Hostname() == "" {
		return
	}
	port := u.Port()
	if port == "" {
		port = "8443"
	}
	if p := os.Getenv("BURROW_UDP_RELAY_PORT"); p != "" {
		port = p
	}
	addr, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		log.Printf("udp relay disabled (cannot resolve %s): %v", u.Hostname(), err)
		return
	}
	b.ur = &udpRelay{
		addr:    addr,
		authKey: []byte(u.Query().Get("auth")),
		peers:   make(map[[8]byte][32]byte),
	}
	go b.udpRelayLoop()
}

// AddRelayPeer tells the UDP relay path which public keys it may receive from
// (packets carry only an 8-byte id). Call it for every peer.
func (b *HybridBind) AddRelayPeer(key [32]byte) {
	if b.ur == nil {
		return
	}
	b.ur.peersMu.Lock()
	b.ur.peers[relayID(key)] = key
	b.ur.peersMu.Unlock()
}

// RelayMode names the relay transport currently used for relayed traffic.
func (b *HybridBind) RelayMode() string {
	if b.ur != nil && b.ur.up.Load() {
		return "UDP Relay"
	}
	return "WebSocket Relay"
}

func (b *HybridBind) udpRelayUp() bool { return b.ur != nil && b.ur.up.Load() }

// udpRelayLoop registers with the relay and keeps the registration (and the
// NAT mapping) alive. If the relay stops answering, traffic falls back to the
// WebSocket relay until registration succeeds again.
func (b *HybridBind) udpRelayLoop() {
	r := b.ur
	hello := make([]byte, 33)
	hello[0] = urHello
	copy(hello[1:], b.myPubKey[:])
	ka := make([]byte, 9)
	ka[0] = urKeepalive

	t := time.NewTicker(time.Second)
	defer t.Stop()
	tick, wasUp := 0, false
	for {
		select {
		case <-b.shutdownCh:
			return
		case <-t.C:
		}
		up := r.up.Load()
		if up != wasUp {
			tick, wasUp = 0, up
		}
		tick++
		if up {
			if time.Since(time.Unix(0, r.lastEcho.Load())) > urDeadAfter {
				r.up.Store(false)
				log.Printf("udp relay not answering, falling back to WebSocket relay")
				continue
			}
			if tick%urKeepaliveEvery == 0 {
				binary.BigEndian.PutUint64(ka[1:], uint64(time.Now().UnixNano()))
				_, _ = b.udpConn.WriteToUDP(ka, r.addr)
			}
			// the registration is tied to the token's lifetime: renew it early
			if time.Since(time.Unix(0, r.lastAuth.Load())) > urReauthEvery && tick%urKeepaliveEvery == 0 {
				_, _ = b.udpConn.WriteToUDP(hello, r.addr)
			}
			continue
		}
		if tick <= 10 || tick%5 == 0 { // retry fast at first, then back off
			_, _ = b.udpConn.WriteToUDP(hello, r.addr)
		}
	}
}

// handleRelayUDP processes a datagram that arrived from the relay's address.
func (b *HybridBind) handleRelayUDP(p []byte) {
	r := b.ur
	if len(p) == 0 {
		return
	}
	switch p[0] {
	case urChallenge:
		if len(p) != 17 {
			return
		}
		cookie := p[1:]
		var m []byte
		if tok := b.relayTokenBytes(); tok != nil {
			// per-device token: proves ownership of exactly this key
			m = make([]byte, 0, 1+16+urTokenSize)
			m = append(m, urAuth2)
			m = append(m, cookie...)
			m = append(m, tok...)
		} else if len(r.authKey) > 0 {
			// legacy shared key (migration only)
			m = make([]byte, 0, 65)
			m = append(m, urAuth)
			m = append(m, b.myPubKey[:]...)
			m = append(m, cookie...)
			m = append(m, relayMAC(r.authKey, b.myPubKey, cookie)...)
		} else {
			return // nothing to authenticate with yet; retry after the next poll
		}
		_, _ = b.udpConn.WriteToUDP(m, r.addr)
	case urOK:
		if len(p) != 9 {
			return
		}
		r.lastEcho.Store(time.Now().UnixNano())
		r.lastAuth.Store(time.Now().UnixNano())
		if !r.up.Swap(true) {
			log.Printf("udp relay registered (%s)", r.addr)
		}
	case urErr:
		if r.up.Swap(false) {
			log.Printf("udp relay forgot us, re-registering")
		}
	case urKeepalive:
		r.lastEcho.Store(time.Now().UnixNano())
	case urData:
		if len(p) <= urHeader {
			return
		}
		r.lastEcho.Store(time.Now().UnixNano())
		var id [8]byte
		copy(id[:], p[1:9])
		r.peersMu.RLock()
		key, ok := r.peers[id]
		r.peersMu.RUnlock()
		if !ok {
			return
		}
		if isDisco(p[urHeader:]) {
			b.handleDisco(p[urHeader:], netip.AddrPort{})
			return
		}
		data := getPkt(len(p) - urHeader)
		copy(data, p[urHeader:])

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

func (b *HybridBind) sendUDPRelay(key [32]byte, pkt []byte) {
	id := relayID(key)
	frame := getPkt(urHeader + len(pkt))
	frame[0] = urData
	copy(frame[1:9], id[:])
	copy(frame[urHeader:], pkt)
	if _, err := b.udpConn.WriteToUDP(frame, b.ur.addr); err != nil {
		atomic.AddInt64(&b.txDropCount, 1)
	}
	putPkt(frame)
}

// relayTokenBytes is the decoded per-device token, or nil if none is set yet.
func (b *HybridBind) relayTokenBytes() []byte {
	s := b.relayTokenStr()
	if s == "" {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(raw) != urTokenSize {
		return nil
	}
	return raw
}
