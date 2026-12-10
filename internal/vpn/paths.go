package vpn

// Path discovery: finding a direct UDP route to each peer and noticing when it
// stops working.
//
//   - ping/pong: a path counts only after a round trip. Both are signed with a
//     key derived from the two devices' WireGuard keys, so nobody else can
//     forge them or steer traffic.
//   - callme: sent through the relay with this device's addresses, so both sides
//     start pinging at the same moment, which is what opens most NATs.
//   - every address that answers is kept, and the fastest one is used.
//   - while on the relay, direct paths are retried.
//
// Wire format: magic(4) type(1) sender(32) body mac(16)
//   ping: txid(12)    pong: txid(12)    callme: count(1) {ip(16) port(2)}

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/crypto/curve25519"
)

const (
	discoPing byte = iota + 1
	discoPong
	discoCallMe
)

const (
	discoHeader = 4 + 1 + 32
	discoMAC    = 16
	txLen       = 12

	heartbeatEvery = 3 * time.Second  // keeps the used path open and checks it
	pathTimeout    = 10 * time.Second // no pong for this long: path is gone
	rescanEvery    = time.Minute      // look for a faster path while direct
	retrySoon      = 5 * time.Second  // retry interval just after losing a path
	retryLater     = 30 * time.Second // ...and once it has stayed lost
	retrySoonFor   = time.Minute
	relayPingEvery = 5 * time.Second // liveness of a relayed peer
	burstRounds    = 6
	maxCandidates  = 32
	maxCallMe      = 16
	learnedTTL     = 2 * time.Minute
)

// 'B' cannot start a WireGuard (1-4) or STUN (0-1) packet.
var discoMagic = [4]byte{'B', 'R', 'W', '2'}

func isDisco(p []byte) bool {
	return len(p) >= discoHeader+discoMAC && [4]byte(p[:4]) == discoMagic
}

type candidate struct {
	pong    time.Time // last proof it works, zero = never
	rtt     time.Duration
	learned time.Time // set for addresses seen in traffic, not advertised
}

type peerPath struct {
	mac        []byte
	advertised map[netip.AddrPort]bool
	candidates map[netip.AddrPort]*candidate
	best       netip.AddrPort // zero: use the relay
	lostAt     time.Time
	lastBeat   time.Time
	lastTry    time.Time
	lastScan   time.Time
	lastRelay  time.Time
	lastCall   time.Time
	burst      int
}

type pending struct {
	key  [32]byte
	to   netip.AddrPort // zero: sent through the relay
	sent time.Time
}

type pathManager struct {
	self      [32]byte
	priv      [32]byte
	sendUDP   func(netip.AddrPort, []byte)
	sendRelay func([32]byte, []byte)
	seen      func([32]byte)          // any valid message from the peer
	own       func() []netip.AddrPort // this device's addresses, for callme
	now       func() time.Time

	mu    sync.Mutex
	peers map[[32]byte]*peerPath
	waits map[[txLen]byte]pending
}

func newPathManager(self, priv [32]byte) *pathManager {
	return &pathManager{
		self: self, priv: priv, now: time.Now,
		peers: map[[32]byte]*peerPath{}, waits: map[[txLen]byte]pending{},
		seen: func([32]byte) {}, own: func() []netip.AddrPort { return nil },
	}
}

// pairKey is the same on both devices and known to no one else.
func pairKey(priv, peer [32]byte) []byte {
	shared, err := curve25519.X25519(priv[:], peer[:])
	if err != nil {
		return nil
	}
	m := hmac.New(sha256.New, shared)
	m.Write([]byte("burrow-disco-v2"))
	return m.Sum(nil)
}

// sum binds a message to its recipient, so it cannot be reflected back.
func sum(key, msg []byte, to [32]byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	m.Write(to[:])
	return m.Sum(nil)[:discoMAC]
}

func (m *pathManager) seal(p *peerPath, to [32]byte, typ byte, body []byte) []byte {
	out := make([]byte, 0, discoHeader+len(body)+discoMAC)
	out = append(append(append(out, discoMagic[:]...), typ), m.self[:]...)
	out = append(out, body...)
	return append(out, sum(p.mac, out, to)...)
}

func unmap(a netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
}

func usable(a netip.AddrPort) bool {
	ip := a.Addr()
	return a.IsValid() && a.Port() != 0 && !ip.IsUnspecified() && !ip.IsLoopback() &&
		!ip.IsMulticast() && !ip.IsLinkLocalUnicast()
}

// SetPeers installs the current peers and the addresses the server lists.
func (m *pathManager) SetPeers(peers map[[32]byte][]netip.AddrPort) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for key := range m.peers {
		if _, ok := peers[key]; !ok {
			delete(m.peers, key)
		}
	}
	for key, addrs := range peers {
		p := m.peers[key]
		if p == nil {
			mac := pairKey(m.priv, key)
			if mac == nil {
				continue
			}
			p = &peerPath{mac: mac, candidates: map[netip.AddrPort]*candidate{}, lostAt: m.now()}
			m.peers[key] = p
		}
		advertised := map[netip.AddrPort]bool{}
		changed := false
		for _, a := range addrs {
			if a = unmap(a); !usable(a) {
				continue
			}
			advertised[a] = true
			if !p.advertised[a] {
				changed = true
			}
			if p.candidates[a] == nil && len(p.candidates) < maxCandidates {
				p.candidates[a] = &candidate{}
			}
		}
		for a, c := range p.candidates {
			if !advertised[a] && c.learned.IsZero() && a != p.best {
				delete(p.candidates, a)
			}
		}
		p.advertised = advertised
		if changed && !p.best.IsValid() {
			p.lastTry = time.Time{} // new addresses: try right away
		}
	}
}

// Direct returns the proven direct address of a peer, if any.
func (m *pathManager) Direct(key [32]byte) (netip.AddrPort, time.Duration, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.peers[key]
	if p == nil || !p.best.IsValid() || m.now().Sub(p.candidates[p.best].pong) > pathTimeout {
		return netip.AddrPort{}, 0, false
	}
	return p.best, p.candidates[p.best].rtt, true
}

// ping must be called with m.mu held; it returns the datagram to send.
func (m *pathManager) ping(key [32]byte, p *peerPath, to netip.AddrPort) []byte {
	var tx [txLen]byte
	if _, err := rand.Read(tx[:]); err != nil {
		return nil
	}
	m.waits[tx] = pending{key: key, to: to, sent: m.now()}
	return m.seal(p, key, discoPing, tx[:])
}

type outgoing struct {
	to  netip.AddrPort // zero: relay
	key [32]byte
	pkt []byte
}

func (m *pathManager) flush(out []outgoing) {
	for _, o := range out {
		switch {
		case o.pkt == nil:
		case o.to.IsValid():
			m.sendUDP(o.to, o.pkt)
		default:
			m.sendRelay(o.key, o.pkt)
		}
	}
}

func (m *pathManager) callMe(key [32]byte, p *peerPath, own []netip.AddrPort) outgoing {
	if len(own) > maxCallMe {
		own = own[:maxCallMe]
	}
	body := []byte{byte(len(own))}
	for _, a := range own {
		ip := a.Addr().As16()
		body = binary.BigEndian.AppendUint16(append(body, ip[:]...), a.Port())
	}
	return outgoing{key: key, pkt: m.seal(p, key, discoCallMe, body)}
}

// Tick sends whatever is due. Call it a few times a second.
func (m *pathManager) Tick() {
	own := m.own()
	m.mu.Lock()
	now := m.now()
	var out []outgoing
	for tx, w := range m.waits {
		if now.Sub(w.sent) > pathTimeout {
			delete(m.waits, tx)
		}
	}
	for key, p := range m.peers {
		for a, c := range p.candidates {
			if !c.learned.IsZero() && now.Sub(c.learned) > learnedTTL && a != p.best && !p.advertised[a] {
				delete(p.candidates, a)
			}
		}
		if p.best.IsValid() && now.Sub(p.candidates[p.best].pong) > pathTimeout {
			p.best, p.lostAt, p.lastTry = netip.AddrPort{}, now, time.Time{}
		}
		if p.best.IsValid() {
			if now.Sub(p.lastBeat) >= heartbeatEvery {
				p.lastBeat = now
				out = append(out, outgoing{to: p.best, pkt: m.ping(key, p, p.best)})
			}
			if now.Sub(p.lastScan) >= rescanEvery {
				p.lastScan, p.burst = now, 1
			}
		} else {
			wait := retrySoon
			if now.Sub(p.lostAt) > retrySoonFor {
				wait = retryLater
			}
			if now.Sub(p.lastTry) >= wait {
				p.lastTry, p.burst = now, burstRounds
				out = append(out, m.callMe(key, p, own))
			}
			if now.Sub(p.lastRelay) >= relayPingEvery {
				p.lastRelay = now
				out = append(out, outgoing{key: key, pkt: m.ping(key, p, netip.AddrPort{})})
			}
		}
		if p.burst > 0 {
			p.burst--
			for a := range p.candidates {
				out = append(out, outgoing{to: a, pkt: m.ping(key, p, a)})
			}
		}
	}
	m.mu.Unlock()
	m.flush(out)
}

// Handle processes a discovery datagram. from is zero when it came by relay.
func (m *pathManager) Handle(pkt []byte, from netip.AddrPort) {
	if !isDisco(pkt) {
		return
	}
	typ, body := pkt[4], pkt[discoHeader:len(pkt)-discoMAC]
	key := [32]byte(pkt[5:discoHeader])
	if from.IsValid() {
		from = unmap(from)
	}

	m.mu.Lock()
	p := m.peers[key]
	if p == nil || !hmac.Equal(pkt[len(pkt)-discoMAC:], sum(p.mac, pkt[:len(pkt)-discoMAC], m.self)) {
		m.mu.Unlock()
		return
	}
	now := m.now()
	var out []outgoing
	switch {
	case typ == discoPing && len(body) == txLen:
		out = append(out, outgoing{to: from, key: key, pkt: m.seal(p, key, discoPong, body)})
		// An address the peer reached us from is worth trying even if nobody
		// advertised it (its NAT may use a different port towards us).
		if from.IsValid() && usable(from) && p.candidates[from] == nil && len(p.candidates) < maxCandidates {
			p.candidates[from] = &candidate{learned: now}
			out = append(out, outgoing{to: from, pkt: m.ping(key, p, from)})
		}
	case typ == discoPong && len(body) == txLen:
		w, ok := m.waits[[txLen]byte(body)]
		if !ok || w.key != key {
			break
		}
		delete(m.waits, [txLen]byte(body))
		c := p.candidates[w.to]
		if !w.to.IsValid() || !from.IsValid() || c == nil {
			break
		}
		c.pong, c.rtt = now, now.Sub(w.sent)
		cur := p.candidates[p.best]
		// Switch only for a clearly faster path, to avoid flapping.
		if !p.best.IsValid() || now.Sub(cur.pong) > pathTimeout || c.rtt < cur.rtt*7/10 {
			p.best, p.lastScan = w.to, now
		}
	case typ == discoCallMe && !from.IsValid() && len(body) >= 1:
		if now.Sub(p.lastCall) < time.Second || len(body) != 1+int(body[0])*18 || int(body[0]) > maxCallMe {
			break
		}
		p.lastCall, p.burst = now, burstRounds
		for i := 1; i+18 <= len(body); i += 18 {
			a := unmap(netip.AddrPortFrom(netip.AddrFrom16([16]byte(body[i:i+16])), binary.BigEndian.Uint16(body[i+16:])))
			if usable(a) && p.candidates[a] == nil && len(p.candidates) < maxCandidates {
				p.candidates[a] = &candidate{learned: now}
			}
		}
		// Fire now rather than at the next tick: the other side is firing.
		for a := range p.candidates {
			out = append(out, outgoing{to: a, pkt: m.ping(key, p, a)})
		}
	}
	m.mu.Unlock()
	m.seen(key)
	m.flush(out)
}
