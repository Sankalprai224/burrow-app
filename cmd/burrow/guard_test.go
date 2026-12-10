package main

import (
	"errors"
	"strings"
	"testing"
)

var sunshine = []PortRule{{"tcp", 47984, 47990}, {"tcp", 48010, 48010}, {"udp", 47998, 48010}}

func TestGuardRulesetGuest(t *testing.T) {
	r := guardRuleset("wg0", []PeerInfo{
		{ID: "100.64.0.9/32", Access: "guest", Inbound: sunshine},
		{ID: "100.64.0.2/32", Access: "own"},
	})
	for _, want := range []string{
		`iifname "wg0" ip saddr 100.64.0.9 ct state established,related accept`,
		`tcp dport { 47984-47990, 48010 } accept`,
		`udp dport { 47998-48010 } accept`,
		`ip saddr 100.64.0.9 drop`,
		"hook input",
	} {
		if !strings.Contains(r, want) {
			t.Errorf("missing %q in:\n%s", want, r)
		}
	}
	if strings.Contains(r, "100.64.0.2") {
		t.Error("own-account peer must not be touched by the guard")
	}
	// the drop must come after the accepts for the same peer
	if strings.Index(r, "ip saddr 100.64.0.9 drop") < strings.Index(r, "udp dport") {
		t.Error("drop rule precedes accept rules")
	}
}

func TestGuardRulesetSharedAllowsNoNewInbound(t *testing.T) {
	r := guardRuleset("wg0", []PeerInfo{{ID: "100.64.0.7", Access: "shared", Inbound: sunshine}})
	if strings.Contains(r, "dport") {
		t.Errorf("shared peers get no port allowances even if rules were sent:\n%s", r)
	}
	if !strings.Contains(r, "established,related accept") || !strings.Contains(r, "drop") {
		t.Errorf("shared peer needs reply traffic allowed and everything else dropped:\n%s", r)
	}
}

func TestGuardRulesetEmptyAndHostile(t *testing.T) {
	if guardRuleset("wg0", []PeerInfo{{ID: "100.64.0.2", Access: "own"}, {ID: "100.64.0.3"}}) != "" {
		t.Error("no cross-account peers must give an empty ruleset")
	}
	// bad ids and bad ports must not reach nft
	r := guardRuleset("wg0", []PeerInfo{
		{ID: "100.64.0.9; flush ruleset", Access: "guest", Inbound: sunshine},
		{ID: "100.64.0.8", Access: "guest", Inbound: []PortRule{{"tcp", 0, 70000}, {"tcp; x", 1, 2}, {"udp", 53, 53}}},
	})
	if strings.Contains(r, "flush") || strings.Contains(r, "70000") || strings.Contains(r, "x") && strings.Contains(r, "tcp; x") {
		t.Errorf("unsafe input leaked into ruleset:\n%s", r)
	}
	if !strings.Contains(r, "udp dport { 53 } accept") || strings.Contains(r, "tcp dport") {
		t.Errorf("only the valid rule should remain:\n%s", r)
	}
}

func TestEnforceFailsClosed(t *testing.T) {
	peers := []PeerInfo{{ID: "100.64.0.2", Access: "own"}, {ID: "100.64.0.9", Access: "guest", Inbound: sunshine}, {ID: "100.64.0.7", Access: "shared"}}
	fail := func(string, []PeerInfo) error { return errors.New("no nft") }
	got := enforceGuestPolicy("wg0", peers, fail)
	if len(got) != 1 || got[0].ID != "100.64.0.2" {
		t.Fatalf("expected only the own peer to survive, got %+v", got)
	}
	ok := func(string, []PeerInfo) error { return nil }
	if len(enforceGuestPolicy("wg0", peers, ok)) != 3 {
		t.Fatal("all peers should be kept when the guard installs")
	}
	// no cross-account peers + failing cleanup must not drop own peers
	own := []PeerInfo{{ID: "100.64.0.2"}}
	if len(enforceGuestPolicy("wg0", own, fail)) != 1 {
		t.Fatal("own peers dropped on an irrelevant firewall error")
	}
}
