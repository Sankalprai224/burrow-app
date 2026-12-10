package main

import (
	"strings"
	"testing"
)

func TestGuardPlanWindows(t *testing.T) {
	sun := []PortRule{{"tcp", 47984, 47990}, {"tcp", 48010, 48010}, {"udp", 47998, 48010}}
	rules := guardPlan([]PeerInfo{
		{ID: "100.64.0.2/32"},             // own (empty access)
		{ID: "100.64.0.3", Access: "own"}, // own
		{ID: "100.64.0.9", Access: "guest", Inbound: sun},
		{ID: "100.64.0.7", Access: "shared"}, // no inbound allowance at all
		{ID: "bad; ip", Access: "guest", Inbound: sun},
	})
	joined := ""
	for _, r := range rules {
		joined += r.Name + " " + strings.Join(r.Args, " ") + "\n"
	}
	for _, want := range []string{
		"Burrow Own Peers In dir=in action=allow protocol=any remoteip=100.64.0.2,100.64.0.3",
		"Burrow Guard 100.64.0.9 tcp dir=in action=allow protocol=TCP localport=47984-47990,48010 remoteip=100.64.0.9",
		"Burrow Guard 100.64.0.9 udp dir=in action=allow protocol=UDP localport=47998-48010 remoteip=100.64.0.9",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "100.64.0.7") || strings.Contains(joined, "bad") {
		t.Errorf("shared or invalid peers must get no allow rule:\n%s", joined)
	}
	if len(guardPlan([]PeerInfo{{ID: "100.64.0.7", Access: "shared"}})) != 0 {
		t.Error("only a shared peer: expect no allow rules")
	}
}
