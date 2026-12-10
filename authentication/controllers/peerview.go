package controllers

import (
	"burrow/models"
	"burrow/pkg/types"
	"encoding/json"
	"sort"
	"time"
)

// PeerView is one peer as seen by a particular requesting device.
type PeerView struct {
	Device  models.Device
	Access  string // "own", "guest" or "shared"; see types.PeerInfo
	Inbound []types.PortRule
}

// BuildPeerView decides which devices `me` may see, and under what terms.
//
//   - Devices of the same account are visible and fully trusted ("own").
//   - Devices of OTHER accounts are invisible unless a share links them:
//   - if another account shared one of ITS devices with my account, I see
//     that device ("shared": I may connect to it, it may not connect to me);
//   - if I am the shared device, I see every device of the grantee account
//     ("guest": they may reach only the shared ports on me).
//
// When two shares overlap, "guest" (with its port list) wins, since it is the
// only one that restricts inbound traffic to specific ports.
func BuildPeerView(me models.Device, all []models.Device, shares []models.Share, now time.Time) []PeerView {
	byUser := map[uint][]models.Device{}
	byID := map[uint]models.Device{}
	for _, d := range all {
		byUser[d.UserID] = append(byUser[d.UserID], d)
		byID[d.ID] = d
	}

	out := map[string]*PeerView{}
	add := func(d models.Device, access string, rules []types.PortRule) {
		if d.PublicKey == me.PublicKey {
			return
		}
		pv := out[d.PublicKey]
		if pv == nil {
			pv = &PeerView{Device: d, Access: access}
			out[d.PublicKey] = pv
		}
		switch {
		case access == "own":
			pv.Access = "own"
		case pv.Access == "own":
		case access == "guest":
			pv.Access = "guest"
			pv.Inbound = append(pv.Inbound, rules...)
		}
	}

	for _, d := range byUser[me.UserID] {
		add(d, "own", nil)
	}
	for _, s := range shares {
		if !s.Active(now) {
			continue
		}
		switch {
		case s.GranteeUserID == me.UserID:
			if d, ok := byID[s.DeviceID]; ok && d.UserID == s.OwnerUserID {
				add(d, "shared", nil)
			}
		case s.OwnerUserID == me.UserID && s.DeviceID == me.ID:
			var rules []types.PortRule
			if err := json.Unmarshal([]byte(s.Rules), &rules); err != nil {
				continue // corrupt rules: grant nothing rather than everything
			}
			for _, d := range byUser[s.GranteeUserID] {
				add(d, "guest", rules)
			}
		}
	}

	res := make([]PeerView, 0, len(out))
	for _, pv := range out {
		pv.Inbound = mergeRules(pv.Inbound)
		res = append(res, *pv)
	}
	sort.Slice(res, func(i, j int) bool { return res[i].Device.AssignedIP < res[j].Device.AssignedIP })
	return res
}

func mergeRules(in []types.PortRule) []types.PortRule {
	seen := map[types.PortRule]bool{}
	var out []types.PortRule
	for _, r := range in {
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	return out
}
