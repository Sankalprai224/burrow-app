//go:build linux

package main

// Tailscale drops traffic from 100.64.0.0/10 that does not arrive on its own
// interface, which silently kills Burrow. While that rule exists, `up` keeps an
// accept rule for its own interface above it.

import (
	"log"
	"os/exec"
	"strings"
)

const coexistTag = "burrow-over-tailscale"

var iptables = func(args ...string) (string, error) {
	out, err := exec.Command("iptables", append([]string{"-w"}, args...)...).Output()
	return string(out), err
}

func coexistRule(iface string) []string {
	return []string{"-i", iface, "-s", "100.64.0.0/16", "-m", "comment", "--comment", coexistTag, "-j", "ACCEPT"}
}

func tailscaleBlocks() bool {
	out, err := iptables("-S", "ts-input")
	return err == nil && strings.Contains(out, "100.64.0.0/10") && strings.Contains(out, "-j DROP")
}

// ensureCoexist is called on every poll: Tailscale puts its rules back on top
// whenever it restarts.
func ensureCoexist(iface string) {
	if !tailscaleBlocks() {
		removeCoexist(iface)
		return
	}
	out, err := iptables("-S", "INPUT")
	if err != nil {
		return
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "-A INPUT") {
			if strings.Contains(line, coexistTag) && strings.Contains(line, "-i "+iface+" ") {
				return // already first
			}
			break
		}
	}
	removeCoexist(iface)
	if _, err := iptables(append([]string{"-I", "INPUT", "1"}, coexistRule(iface)...)...); err != nil {
		log.Printf("Tailscale is blocking Burrow and the rule to fix it failed: %v", err)
		return
	}
	log.Printf("Tailscale detected: allowed Burrow traffic on %s past its filter", iface)
}

func removeCoexist(iface string) {
	for i := 0; i < 20; i++ {
		if _, err := iptables(append([]string{"-D", "INPUT"}, coexistRule(iface)...)...); err != nil {
			return
		}
	}
}
