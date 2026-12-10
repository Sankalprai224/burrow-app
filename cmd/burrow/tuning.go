package main

import (
	"context"

	"burrow/internal/vpn"
)

// startNetworkTuning is the one hook the client start-up calls: egress limit /
// auto-shaping (autoshape.go) and link failover (failover.go). Both are off
// unless their environment variables are set.
func startNetworkTuning(ctx context.Context, bind *vpn.HybridBind, relayURL string) {
	startAutoShape(ctx, bind, relayURL)
	startLinkFailover(ctx, relayURL)
}

// stopNetworkTuning undoes what startNetworkTuning changed on the host (default
// route metrics). Call it during shutdown.
func stopNetworkTuning() { stopLinkFailover() }
