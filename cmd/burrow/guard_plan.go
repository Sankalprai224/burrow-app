package main

import (
	"fmt"
	"sort"
	"strings"
)

const guardPrefix = "Burrow Guard "

// guardPlan is the pure part: the netsh rule list for a peer set.
type guardRule struct {
	Name string
	Args []string
}

func guardPlan(peers []PeerInfo) []guardRule {
	var own []string
	var rules []guardRule
	for _, p := range peers {
		ip := peerIP(p)
		if ip == "" {
			continue
		}
		switch p.Access {
		case "guest":
			for _, proto := range []string{"tcp", "udp"} {
				ports := portSet(p.Inbound, proto)
				if ports == "" {
					continue
				}
				rules = append(rules, guardRule{
					Name: fmt.Sprintf("%s%s %s", guardPrefix, ip, proto),
					Args: []string{"dir=in", "action=allow", "protocol=" + strings.ToUpper(proto),
						"localport=" + strings.ReplaceAll(ports, " ", ""), "remoteip=" + ip, "profile=any", "enable=yes"},
				})
			}
		case "shared":
			// nothing: no inbound allowance
		default:
			own = append(own, ip)
		}
	}
	sort.Strings(own)
	if len(own) > 0 {
		rules = append([]guardRule{{
			Name: "Burrow Own Peers In",
			Args: []string{"dir=in", "action=allow", "protocol=any", "remoteip=" + strings.Join(own, ","), "profile=any", "enable=yes"},
		}}, rules...)
	}
	sort.SliceStable(rules, func(i, j int) bool { return rules[i].Name < rules[j].Name })
	return rules
}
