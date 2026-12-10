package vpn

// A diagnostic switch to compare the direct path with the relay on the same
// connection, and counters that prove which way the data actually went.

import (
	"net"
	"net/netip"
)

// ForceRelay sends everything this device transmits through the relay.
func (b *HybridBind) ForceRelay(on bool) { b.relayOnly.Store(on) }

// RouteStats reports whether the relay is forced and the WireGuard bytes sent
// each way since start.
func (b *HybridBind) RouteStats() (forced bool, direct, relayed int64) {
	return b.relayOnly.Load(), b.txDirectBytes.Load(), b.txRelayBytes.Load()
}

// redirect finds the peer behind a direct address. WireGuard follows incoming
// packets back to a direct address, so forcing the relay has to happen on send.
func (b *HybridBind) redirect(addr *net.UDPAddr) (*RelayEndpoint, bool) {
	if !b.relayOnly.Load() || b.paths == nil {
		return nil, false
	}
	key, ok := b.paths.keyFor(addr.AddrPort())
	if !ok {
		return nil, false
	}
	return &RelayEndpoint{Key: key}, true
}

func (m *pathManager) keyFor(a netip.AddrPort) ([32]byte, bool) {
	a = unmap(a)
	m.mu.Lock()
	defer m.mu.Unlock()
	for key, p := range m.peers {
		if p.candidates[a] != nil {
			return key, true
		}
	}
	return [32]byte{}, false
}
