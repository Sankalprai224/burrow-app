package controllers

import (
	"burrow/models"
	"burrow/pkg/types"
	"encoding/json"
	"testing"
	"time"
)

func dev(id, user uint, key, ip string) models.Device {
	d := models.Device{PublicKey: key, AssignedIP: ip, UserID: user}
	d.ID = id
	return d
}

func share(owner, devID, grantee uint, spec string, exp *time.Time) models.Share {
	r, _ := ParsePortSpec(spec)
	raw, _ := json.Marshal(r)
	return models.Share{OwnerUserID: owner, DeviceID: devID, GranteeUserID: grantee, Rules: string(raw), ExpiresAt: exp}
}

func keys(v []PeerView) map[string]string {
	m := map[string]string{}
	for _, p := range v {
		m[p.Device.PublicKey] = p.Access
	}
	return m
}

var (
	a1 = dev(1, 10, "A1", "100.64.0.1/32") // alice's PC (shared)
	a2 = dev(2, 10, "A2", "100.64.0.2/32") // alice's laptop (not shared)
	b1 = dev(3, 20, "B1", "100.64.0.3/32") // bob's laptop
	b2 = dev(4, 20, "B2", "100.64.0.4/32") // bob's phone
	c1 = dev(5, 30, "C1", "100.64.0.5/32") // stranger
	al = []models.Device{a1, a2, b1, b2, c1}
	t0 = time.Unix(1_700_000_000, 0)
)

func TestIsolationWithoutShares(t *testing.T) {
	got := keys(BuildPeerView(a1, al, nil, t0))
	if len(got) != 1 || got["A2"] != "own" {
		t.Fatalf("alice's PC should only see her own laptop, got %v", got)
	}
	if got := keys(BuildPeerView(c1, al, nil, t0)); len(got) != 0 {
		t.Fatalf("a lone account must see nobody, got %v", got)
	}
}

func TestShareGivesGuestAndShared(t *testing.T) {
	sh := []models.Share{share(10, 1, 20, "sunshine", nil)}

	// Alice's shared PC sees bob's devices as guests with the sunshine ports.
	v := BuildPeerView(a1, al, sh, t0)
	got := keys(v)
	if got["B1"] != "guest" || got["B2"] != "guest" || got["A2"] != "own" || len(got) != 3 {
		t.Fatalf("a1 view wrong: %v", got)
	}
	for _, p := range v {
		if p.Access == "guest" && len(p.Inbound) == 0 {
			t.Fatal("guest must carry port rules")
		}
	}

	// Alice's OTHER device must not see bob at all.
	if got := keys(BuildPeerView(a2, al, sh, t0)); got["B1"] != "" || got["A1"] != "own" {
		t.Fatalf("unshared device leaked: %v", got)
	}

	// Bob's devices see ONLY the shared device, with no inbound rights.
	for _, me := range []models.Device{b1, b2} {
		bv := BuildPeerView(me, al, sh, t0)
		g := keys(bv)
		if g["A1"] != "shared" || g["A2"] != "" {
			t.Fatalf("grantee view wrong: %v", g)
		}
		for _, p := range bv {
			if p.Access == "shared" && len(p.Inbound) != 0 {
				t.Fatal("shared peer must have no inbound ports")
			}
		}
	}

	// The stranger is unaffected.
	if len(BuildPeerView(c1, al, sh, t0)) != 0 {
		t.Fatal("stranger saw something")
	}
}

func TestExpiredShareIgnored(t *testing.T) {
	past := t0.Add(-time.Hour)
	sh := []models.Share{share(10, 1, 20, "sunshine", &past)}
	if got := keys(BuildPeerView(a1, al, sh, t0)); got["B1"] != "" {
		t.Fatalf("expired share still active: %v", got)
	}
}

func TestForgedShareCannotExposeAnotherUsersDevice(t *testing.T) {
	// A share row whose owner does not own the device must grant nothing.
	sh := []models.Share{share(30, 1, 20, "all", nil)} // c claims to share alice's a1 with bob
	if got := keys(BuildPeerView(b1, al, sh, t0)); got["A1"] != "" {
		t.Fatalf("forged share exposed a device: %v", got)
	}
	if got := keys(BuildPeerView(a1, al, sh, t0)); got["B1"] != "" {
		t.Fatalf("forged share exposed guests: %v", got)
	}
}

func TestCorruptRulesGrantNothing(t *testing.T) {
	s := share(10, 1, 20, "sunshine", nil)
	s.Rules = "{not json"
	if got := keys(BuildPeerView(a1, al, []models.Share{s}, t0)); got["B1"] != "" {
		t.Fatalf("corrupt rules granted access: %v", got)
	}
}

func TestMutualShareMergesToGuest(t *testing.T) {
	// alice shares a1 with bob AND bob shares b1 with alice.
	sh := []models.Share{share(10, 1, 20, "tcp:8080", nil), share(20, 3, 10, "udp:9000", nil)}
	v := BuildPeerView(a1, al, sh, t0)
	for _, p := range v {
		if p.Device.PublicKey == "B1" && (p.Access != "guest" || len(p.Inbound) != 1 || p.Inbound[0] != (types.PortRule{Proto: "tcp", From: 8080, To: 8080})) {
			t.Fatalf("mutual share: %+v", p)
		}
	}
}

func TestParsePortSpec(t *testing.T) {
	ok := map[string]int{"sunshine": 3, "tcp:80": 1, "80": 1, "udp:5000-5010,tcp:22": 2, "all": 2}
	for spec, n := range ok {
		r, err := ParsePortSpec(spec)
		if err != nil || len(r) != n {
			t.Errorf("%q -> %v %v", spec, r, err)
		}
	}
	for _, bad := range []string{"", "tcp:0", "tcp:70000", "icmp:1", "tcp:10-5", "tcp:x", ",,"} {
		if _, err := ParsePortSpec(bad); err == nil {
			t.Errorf("%q should fail", bad)
		}
	}
}
