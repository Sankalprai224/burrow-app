package vpn

import (
	"net"
	"net/netip"
	"time"
)

// WithPrivateKey enables direct path discovery; without it everything is relayed.
func WithPrivateKey(key [32]byte) Option { return func(b *HybridBind) { b.privateKey = &key } }

func (b *HybridBind) startPaths() {
	if b.privateKey == nil {
		return
	}
	m := newPathManager(b.myPubKey, *b.privateKey)
	m.sendUDP = func(to netip.AddrPort, p []byte) { _, _ = b.udpConn.WriteToUDP(p, net.UDPAddrFromAddrPort(to)) }
	m.sendRelay = func(key [32]byte, p []byte) { _ = b.Send([][]byte{p}, &RelayEndpoint{Key: key}) }
	m.seen = b.touch
	m.own = func() []netip.AddrPort {
		a, _ := b.ownAddrs.Load().([]netip.AddrPort)
		return a
	}
	b.paths = m
	go func() {
		t := time.NewTicker(200 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-b.shutdownCh:
				return
			case <-t.C:
				m.Tick()
			}
		}
	}()
}

func (b *HybridBind) handleDisco(p []byte, from netip.AddrPort) {
	if b.paths != nil {
		b.paths.Handle(p, from)
	}
}

// touch records that a peer was heard from.
func (b *HybridBind) touch(key [32]byte) {
	hexKey := b.peerHex(key)
	b.pongLock.Lock()
	b.lastPongs[hexKey] = time.Now()
	b.pongLock.Unlock()
}

// SetPeerCandidates installs the peers and the addresses the server lists.
func (b *HybridBind) SetPeerCandidates(peers map[[32]byte][]netip.AddrPort) {
	if b.paths != nil {
		b.paths.SetPeers(peers)
	}
}

// SetOwnAddrs sets the addresses offered to peers for hole punching.
func (b *HybridBind) SetOwnAddrs(a []netip.AddrPort) { b.ownAddrs.Store(a) }

// DirectPath returns a peer's working direct address; false means use the relay.
func (b *HybridBind) DirectPath(key [32]byte) (netip.AddrPort, bool) {
	if b.paths == nil || b.relayOnly.Load() {
		return netip.AddrPort{}, false
	}
	a, _, ok := b.paths.Direct(key)
	return a, ok
}
