//go:build !linux && !windows

package main

import "fmt"

// No guest firewall on this OS yet: cross-account peers are refused (fail closed).
func applyGuard(_ string, peers []PeerInfo) error {
	for _, p := range peers {
		if isCrossAccount(p) {
			return fmt.Errorf("guest firewall not implemented on this OS")
		}
	}
	return nil
}

func removeGuard() {}
