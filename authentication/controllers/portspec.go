package controllers

import (
	"burrow/pkg/types"
	"fmt"
	"strconv"
	"strings"
)

const maxPortRules = 32

// Sunshine/Moonlight ports (GameStream protocol defaults).
var sunshineRules = []types.PortRule{
	{Proto: "tcp", From: 47984, To: 47990},
	{Proto: "tcp", From: 48010, To: 48010},
	{Proto: "udp", From: 47998, To: 48010},
}

// ParsePortSpec turns "sunshine", "tcp:8080", "udp:5000-5010", "all" or a
// comma-separated mix into rules. A bare number means tcp.
func ParsePortSpec(spec string) ([]types.PortRule, error) {
	var rules []types.PortRule
	for _, tok := range strings.Split(spec, ",") {
		tok = strings.ToLower(strings.TrimSpace(tok))
		if tok == "" {
			continue
		}
		switch tok {
		case "sunshine", "moonlight":
			rules = append(rules, sunshineRules...)
			continue
		case "all":
			rules = append(rules, types.PortRule{Proto: "tcp", From: 1, To: 65535}, types.PortRule{Proto: "udp", From: 1, To: 65535})
			continue
		}
		proto, ports := "tcp", tok
		if i := strings.Index(tok, ":"); i >= 0 {
			proto, ports = tok[:i], tok[i+1:]
		}
		if proto != "tcp" && proto != "udp" {
			return nil, fmt.Errorf("bad protocol %q in %q (use tcp or udp)", proto, tok)
		}
		from, to, err := parseRange(ports)
		if err != nil {
			return nil, fmt.Errorf("%q: %v", tok, err)
		}
		rules = append(rules, types.PortRule{Proto: proto, From: from, To: to})
	}
	if len(rules) == 0 {
		return nil, fmt.Errorf("no ports given (try \"sunshine\" or \"tcp:8080\")")
	}
	if len(rules) > maxPortRules {
		return nil, fmt.Errorf("too many rules (max %d)", maxPortRules)
	}
	return rules, nil
}

func parseRange(s string) (int, int, error) {
	lo, hi, isRange := strings.Cut(s, "-")
	from, err := strconv.Atoi(strings.TrimSpace(lo))
	if err != nil {
		return 0, 0, fmt.Errorf("bad port")
	}
	to := from
	if isRange {
		if to, err = strconv.Atoi(strings.TrimSpace(hi)); err != nil {
			return 0, 0, fmt.Errorf("bad port range")
		}
	}
	if from < 1 || to > 65535 || from > to {
		return 0, 0, fmt.Errorf("ports must be within 1-65535 and in order")
	}
	return from, to, nil
}

// FormatPortRules is the human form used by the share list.
func FormatPortRules(rules []types.PortRule) string {
	parts := make([]string, 0, len(rules))
	for _, r := range rules {
		if r.From == r.To {
			parts = append(parts, fmt.Sprintf("%s:%d", r.Proto, r.From))
		} else {
			parts = append(parts, fmt.Sprintf("%s:%d-%d", r.Proto, r.From, r.To))
		}
	}
	return strings.Join(parts, ",")
}
