//go:build linux

package main

import (
	"fmt"
	"log"
	"os/exec"
	"strconv"
	"strings"
	"sync"
)

// Route metrics used while failover is active: the preferred link gets
// preferredMetric, every other listed link gets otherBase + its priority index
// (so a surviving backup still has a default route). The original routes are
// remembered and put back by restore().
const (
	preferredMetric = 50
	otherBase       = 500
)

// defRoute is one `default` route as printed by `ip -4 route show default`.
type defRoute struct {
	via    string
	dev    string
	src    string
	metric int // 0 = not printed (kernel default)
}

// parseDefaultRoutes reads `ip -4 route show default` output.
func parseDefaultRoutes(out string) []defRoute {
	var rs []defRoute
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "default" {
			continue
		}
		var r defRoute
		for i := 1; i+1 < len(f); i++ {
			switch f[i] {
			case "via":
				r.via = f[i+1]
			case "dev":
				r.dev = f[i+1]
			case "src":
				r.src = f[i+1]
			case "metric":
				r.metric, _ = strconv.Atoi(f[i+1])
			}
		}
		if r.dev != "" {
			rs = append(rs, r)
		}
	}
	return rs
}

func (r defRoute) args(verb string, metric int) []string {
	a := []string{"-4", "route", verb, "default"}
	if r.via != "" {
		a = append(a, "via", r.via)
	}
	a = append(a, "dev", r.dev)
	if verb == "add" && r.src != "" {
		a = append(a, "src", r.src)
	}
	return append(a, "metric", strconv.Itoa(metric))
}

type routeSwitcher struct {
	links []string
	run   func(args ...string) (string, error) // injectable for tests

	mu   sync.Mutex
	orig map[string]defRoute // original default route per link
}

func ipRun(args ...string) (string, error) {
	out, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("ip %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func newRouteSwitcher(links []string) (*routeSwitcher, error) {
	if _, err := exec.LookPath("ip"); err != nil {
		return nil, fmt.Errorf("`ip` command not found")
	}
	return &routeSwitcher{links: links, run: ipRun, orig: map[string]defRoute{}}, nil
}

func (s *routeSwitcher) routesOf(link string) ([]defRoute, error) {
	out, err := s.run("-4", "route", "show", "default", "dev", link)
	if err != nil {
		return nil, err
	}
	rs := parseDefaultRoutes(out)
	var mine []defRoute
	for _, r := range rs {
		if r.dev == link {
			mine = append(mine, r)
		}
	}
	return mine, nil
}

// setMetric makes link's default route carry metric (add new, then remove old,
// so there is never a moment without a default route on that link).
func (s *routeSwitcher) setMetric(link string, metric int) error {
	rs, err := s.routesOf(link)
	if err != nil {
		return err
	}
	if len(rs) == 0 {
		return fmt.Errorf("%s has no default route", link)
	}
	if _, ok := s.orig[link]; !ok {
		s.orig[link] = rs[0]
	}
	have := false
	for _, r := range rs {
		if r.metric == metric {
			have = true
		}
	}
	if !have {
		tmpl := rs[0] // live route, so a changed gateway is picked up
		if _, err := s.run(tmpl.args("add", metric)...); err != nil {
			return err
		}
	}
	for _, r := range rs {
		if r.metric != metric {
			if _, err := s.run(r.args("del", r.metric)...); err != nil {
				log.Printf("link failover: %v", err)
			}
		}
	}
	return nil
}

// prefer makes link the preferred default route and demotes the other links.
func (s *routeSwitcher) prefer(link string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Promote first so the new link is already best when the others drop.
	if err := s.setMetric(link, preferredMetric); err != nil {
		return err
	}
	for i, l := range s.links {
		if l == link {
			continue
		}
		if err := s.setMetric(l, otherBase+i*10); err != nil {
			// A link whose default route vanished (interface down) is not fatal.
			log.Printf("link failover: cannot demote %s: %v", l, err)
		}
	}
	return nil
}

// restore puts every link's default route back to its original metric.
func (s *routeSwitcher) restore() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for l, o := range s.orig {
		if err := s.setMetric(l, o.metric); err != nil {
			log.Printf("link failover: restore %s: %v", l, err)
		}
	}
	if len(s.orig) > 0 {
		log.Printf("link failover: default routes restored")
	}
}
