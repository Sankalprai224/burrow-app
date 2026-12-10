//go:build linux

package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestParseDefaultRoutes(t *testing.T) {
	out := "default via 192.168.1.1 dev wlan0 proto dhcp src 192.168.1.20 metric 600\n" +
		"default dev usb0 scope link metric 100\n"
	rs := parseDefaultRoutes(out)
	if len(rs) != 2 || rs[0].via != "192.168.1.1" || rs[0].dev != "wlan0" || rs[0].metric != 600 || rs[0].src != "192.168.1.20" ||
		rs[1].dev != "usb0" || rs[1].via != "" || rs[1].metric != 100 {
		t.Fatalf("%+v", rs)
	}
}

// fakeIP models the kernel's default routes: add/del by (dev, metric).
func fakeIP(routes *[]defRoute, log *[]string) func(args ...string) (string, error) {
	return func(args ...string) (string, error) {
		*log = append(*log, strings.Join(args, " "))
		if args[1] == "route" && args[2] == "show" {
			dev := args[len(args)-1]
			var b strings.Builder
			for _, r := range *routes {
				if r.dev == dev {
					fmt.Fprintf(&b, "default via %s dev %s metric %d\n", r.via, r.dev, r.metric)
				}
			}
			return b.String(), nil
		}
		var r defRoute
		for i := 0; i < len(args)-1; i++ {
			switch args[i] {
			case "via":
				r.via = args[i+1]
			case "dev":
				r.dev = args[i+1]
			case "metric":
				fmt.Sscan(args[i+1], &r.metric)
			}
		}
		if args[2] == "add" {
			*routes = append(*routes, r)
		} else {
			for i, x := range *routes {
				if x.dev == r.dev && x.metric == r.metric {
					*routes = append((*routes)[:i], (*routes)[i+1:]...)
					break
				}
			}
		}
		return "", nil
	}
}

func metricOf(routes []defRoute, dev string) int {
	for _, r := range routes {
		if r.dev == dev {
			return r.metric
		}
	}
	return -1
}

func TestRouteSwitcherPreferAndRestore(t *testing.T) {
	routes := []defRoute{{via: "10.0.0.1", dev: "A", metric: 100}, {via: "10.1.0.1", dev: "B", metric: 200}}
	var cmds []string
	s := &routeSwitcher{links: []string{"A", "B"}, run: fakeIP(&routes, &cmds), orig: map[string]defRoute{}}

	if err := s.prefer("B"); err != nil {
		t.Fatal(err)
	}
	if metricOf(routes, "B") != preferredMetric || metricOf(routes, "A") != otherBase {
		t.Fatalf("routes %+v", routes)
	}
	if len(routes) != 2 {
		t.Fatalf("leaked routes: %+v", routes)
	}
	if err := s.prefer("A"); err != nil {
		t.Fatal(err)
	}
	if metricOf(routes, "A") != preferredMetric || metricOf(routes, "B") != otherBase+10 {
		t.Fatalf("routes %+v", routes)
	}
	s.restore()
	if metricOf(routes, "A") != 100 || metricOf(routes, "B") != 200 || len(routes) != 2 {
		t.Fatalf("not restored: %+v", routes)
	}
}
