//go:build linux

package main

import (
	"bytes"
	"fmt"
	"os/exec"
	"strings"
	"sync"
)

var (
	guardMu   sync.Mutex
	guardLast string
)

// applyGuard installs (or, with no cross-account peers, removes) the nftables
// guard. It only re-applies when the ruleset text changes.
func applyGuard(iface string, peers []PeerInfo) error {
	guardMu.Lock()
	defer guardMu.Unlock()
	rules := guardRuleset(iface, peers)
	if rules == guardLast {
		return nil
	}
	if rules == "" {
		removeGuardLocked()
		guardLast = ""
		return nil
	}
	nft, err := exec.LookPath("nft")
	if err != nil {
		return fmt.Errorf("nft not found (install nftables)")
	}
	cmd := exec.Command(nft, "-f", "-")
	cmd.Stdin = strings.NewReader(rules)
	var out bytes.Buffer
	cmd.Stderr, cmd.Stdout = &out, &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft: %v: %s", err, strings.TrimSpace(out.String()))
	}
	guardLast = rules
	return nil
}

func removeGuardLocked() {
	if nft, err := exec.LookPath("nft"); err == nil {
		_ = exec.Command(nft, "delete", "table", "inet", "burrow_guard").Run()
	}
}

// removeGuard deletes the guard table (client shutdown / `burrow down`).
func removeGuard() {
	guardMu.Lock()
	defer guardMu.Unlock()
	removeGuardLocked()
	guardLast = ""
}
