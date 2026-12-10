package types

import (
	"fmt"
	"net"
	"strconv"
)

type Endpoint struct {
	IP       string `json:"ip"`       // Can be IPv4 or IPv6
	Port     int    `json:"port"`     // Port number
	Protocol string `json:"protocol"` // "udp" or "tcp"
	Type     string `json:"type"`     // "host", "srflx" (server reflexive), "relay" (future)
}

// Helper to parse "ip:port" string into a basic Endpoint struct
// We'll set Protocol and Type separately where this is used.
func ParseEndpointAddress(endpointStr string) (ip string, port int, err error) {
	host, portStr, err := net.SplitHostPort(endpointStr)
	if err != nil {
		err = fmt.Errorf("invalid endpoint format '%s': %w", endpointStr, err)
		return
	}
	port, err = strconv.Atoi(portStr)
	if err != nil {
		err = fmt.Errorf("invalid port '%s': %w", portStr, err)
		return
	}
	ip = host
	return
}

// PortRule is one allowed destination range for a guest peer.
type PortRule struct {
	Proto string `json:"proto"` // "tcp" or "udp"
	From  int    `json:"from"`
	To    int    `json:"to"` // inclusive; equals From for a single port
}

// PeerInfo describes one peer for the polling client.
//
// Access says how the peer relates to the requesting device's account:
//
//	"own"    - same account; unrestricted both ways (the default when empty)
//	"guest"  - a device from another account that was GRANTED access to this
//	           device. It may reach only the ports listed in Inbound.
//	"shared" - another account's device shared WITH this account. This device
//	           may connect to it, but it must never accept inbound connections
//	           from it (Inbound is empty).
type PeerInfo struct {
	ID        string     `json:"id"` // Still AssignedIP
	PublicKey string     `json:"public_key"`
	Name      string     `json:"name,omitempty"`
	Access    string     `json:"access,omitempty"`
	Inbound   []PortRule `json:"inbound,omitempty"`
	Endpoints []Endpoint `json:"endpoints,omitempty"` // Slice to hold all candidates
}

type EndpointResponse struct {
	IPv4    string `json:"ipv4,omitempty"`
	IPv6    string `json:"ipv6,omitempty"`
	Port    string `json:"port"`
	NATType string `json:"nat_type"` // e.g., "unknown", "easy", "likely_symmetric"
}

type PollResponse struct {
	RelayToken string     `json:"relay_token,omitempty"` // per-device relay credential, refreshed each poll
	StunToken  string     `json:"stun_token"`
	Peers      []PeerInfo `json:"peers"`
}
