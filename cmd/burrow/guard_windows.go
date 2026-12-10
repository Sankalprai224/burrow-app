//go:build windows

package main

import (
	"fmt"
	"strings"
	"sync"
)

// Windows guard. Inbound traffic on the overlay is blocked by default, so the
// guard only has to ALLOW what is trusted:
//
//	"Burrow Own Peers In" - everything from this account's own devices
//	"Burrow Guard <ip> tcp|udp" - the granted ports for each guest
//
// Shared peers (and anyone else) get no inbound allowance, so they cannot open
// connections to this PC, while replies to our own connections still work
// (stateful firewall). The earlier blanket "allow 100.64.0.0/16" rule is gone.

var (
	guardMu   sync.Mutex
	guardLast string
)

func netshAdd(name string, args ...string) error {
	_ = command("netsh", "advfirewall", "firewall", "delete", "rule", "name="+name).Run()
	full := append([]string{"advfirewall", "firewall", "add", "rule", "name=" + name}, args...)
	if out, err := command("netsh", full...).CombinedOutput(); err != nil {
		return fmt.Errorf("netsh %q: %v (%s)", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func psRemoveGuardRules() {
	_ = command("powershell", "-NoProfile", "-NonInteractive", "-Command",
		"Remove-NetFirewallRule -DisplayName 'Burrow Guard *','Burrow Own Peers In' -ErrorAction SilentlyContinue").Run()
}

func applyGuard(_ string, peers []PeerInfo) error {
	guardMu.Lock()
	defer guardMu.Unlock()
	rules := guardPlan(peers)
	var key strings.Builder
	for _, r := range rules {
		key.WriteString(r.Name + "|" + strings.Join(r.Args, " ") + "\n")
	}
	if key.String() == guardLast {
		return nil
	}
	psRemoveGuardRules()
	for _, r := range rules {
		if err := netshAdd(r.Name, r.Args...); err != nil {
			psRemoveGuardRules()
			guardLast = ""
			return err
		}
	}
	guardLast = key.String()
	return nil
}

func removeGuard() {
	guardMu.Lock()
	defer guardMu.Unlock()
	psRemoveGuardRules()
	guardLast = ""
}
