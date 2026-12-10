package main

import (
	"context"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"burrow/internal/bwest"
	"burrow/internal/netbind"
)

// Link failover (Linux): BURROW_LINKS=usb0,wlan0 lists uplinks by priority. Once
// a second the relay's UDP port is pinged out of EACH link (socket bound to the
// interface); the highest-priority healthy link gets the best default route.
// The decision logic (linkMachine) is pure and takes time and results as input.

const (
	linkDownAfter  = 3                // consecutive failed pings
	linkUpAfter    = 10 * time.Second // consecutive success before a downed link counts again
	linkPingEvery  = time.Second
	linkPingTimout = 800 * time.Millisecond
)

type linkHealth struct {
	known   bool
	up      bool
	fails   int
	okSince time.Time // start of the current run of successes after a failure
}

// linkMachine is the failover state machine.
type linkMachine struct {
	links  []string // priority order, first is best
	health map[string]*linkHealth
	active string // link currently preferred ("" = none chosen yet)
}

func newLinkMachine(links []string) *linkMachine {
	m := &linkMachine{links: links, health: map[string]*linkHealth{}}
	for _, l := range links {
		m.health[l] = &linkHealth{}
	}
	return m
}

// observe feeds one round of ping results (link -> success) taken at now and
// returns the link that should be preferred and whether that differs from the
// current one. When no link is up the last choice is kept. The caller confirms
// a switch with commit once the route change succeeded.
func (m *linkMachine) observe(now time.Time, ok map[string]bool) (want string, change bool) {
	for _, l := range m.links {
		h := m.health[l]
		good, seen := ok[l]
		if !seen {
			continue
		}
		switch {
		case !h.known: // first sighting: no hysteresis, believe it
			h.known, h.up = true, good
			h.fails = 0
			if !good {
				h.fails = linkDownAfter
			}
			if good {
				h.okSince = now.Add(-linkUpAfter)
			}
		case good:
			h.fails = 0
			if h.okSince.IsZero() {
				h.okSince = now
			}
			if !h.up && now.Sub(h.okSince) >= linkUpAfter {
				h.up = true
			}
		default:
			h.fails++
			h.okSince = time.Time{}
			if h.up && h.fails >= linkDownAfter {
				h.up = false
			}
		}
	}
	want = m.active
	for _, l := range m.links {
		if h := m.health[l]; h.known && h.up {
			want = l
			break
		}
	}
	return want, want != "" && want != m.active
}

func (m *linkMachine) commit(link string) { m.active = link }

// linkMonitor runs a linkMachine against real (or injected) pings and routes.
type linkMonitor struct {
	m     *linkMachine
	ping  func(ctx context.Context, link string) (time.Duration, error)
	apply func(link string) error // make link the preferred default route
	now   func() time.Time

	mu       sync.Mutex
	rtt      map[string]time.Duration
	lastErr  map[string]string
	switches int
	lastSw   time.Time
	lastWhy  string
}

func newLinkMonitor(links []string, ping func(context.Context, string) (time.Duration, error), apply func(string) error) *linkMonitor {
	return &linkMonitor{
		m: newLinkMachine(links), ping: ping, apply: apply, now: time.Now,
		rtt: map[string]time.Duration{}, lastErr: map[string]string{},
	}
}

// tick pings every link concurrently and acts on the result.
func (lm *linkMonitor) tick(ctx context.Context) {
	links := lm.m.links
	res := make([]bool, len(links))
	rtts := make([]time.Duration, len(links))
	errs := make([]string, len(links))
	var wg sync.WaitGroup
	for i, l := range links {
		wg.Add(1)
		go func(i int, l string) {
			defer wg.Done()
			d, err := lm.ping(ctx, l)
			res[i], rtts[i] = err == nil, d
			if err != nil {
				errs[i] = err.Error()
			}
		}(i, l)
	}
	wg.Wait()
	if ctx.Err() != nil {
		return
	}
	ok := map[string]bool{}
	lm.mu.Lock()
	for i, l := range links {
		ok[l] = res[i]
		lm.rtt[l], lm.lastErr[l] = rtts[i], errs[i]
	}
	now := lm.now()
	want, change := lm.m.observe(now, ok)
	lm.mu.Unlock()
	if !change {
		return
	}
	prev := lm.m.active
	if err := lm.apply(want); err != nil {
		log.Printf("link failover: switching to %s failed: %v", want, err)
		return
	}
	lm.mu.Lock()
	lm.m.commit(want)
	lm.switches++
	lm.lastSw = now
	lm.mu.Unlock()
	if prev == "" {
		log.Printf("link failover: using %s", want)
	} else {
		log.Printf("link failover: %s -> %s", prev, want)
	}
}

func (lm *linkMonitor) state() map[string]any {
	lm.mu.Lock()
	defer lm.mu.Unlock()
	links := []map[string]any{}
	for i, l := range lm.m.links {
		h := lm.m.health[l]
		e := map[string]any{"name": l, "priority": i + 1, "up": h.known && h.up, "active": l == lm.m.active, "consecutive_failures": h.fails}
		if d := lm.rtt[l]; d > 0 {
			e["rtt_ms"] = float64(d.Microseconds()) / 1000
		}
		if s := lm.lastErr[l]; s != "" {
			e["last_error"] = s
		}
		links = append(links, e)
	}
	st := map[string]any{"enabled": true, "active": lm.m.active, "links": links, "switches": lm.switches}
	if !lm.lastSw.IsZero() {
		st["last_switch"] = lm.lastSw.Format(time.RFC3339)
	}
	return st
}

var (
	theMonitorMu sync.Mutex
	theMonitor   *linkMonitor
	monitorDone  chan struct{}
	monitorStop  context.CancelFunc
)

// LinkState describes link failover for the status page.
func LinkState() map[string]any {
	theMonitorMu.Lock()
	lm := theMonitor
	theMonitorMu.Unlock()
	if lm == nil {
		return map[string]any{"enabled": false}
	}
	return lm.state()
}

func parseLinks(s string) []string {
	var out []string
	seen := map[string]bool{}
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// startLinkFailover starts the monitor if BURROW_LINKS names at least two links.
func startLinkFailover(ctx context.Context, relayURL string) {
	links := parseLinks(firstNonEmpty(os.Getenv("BURROW_LINKS"), strings.Join(loadConfig().Links, ",")))
	if len(links) == 0 {
		return
	}
	if len(links) < 2 {
		log.Printf("link failover needs two or more links in BURROW_LINKS, got %v", links)
		return
	}
	sw, err := newRouteSwitcher(links)
	if err != nil {
		log.Printf("link failover disabled: %v", err)
		return
	}
	addr, err := relayUDPAddr(relayURL)
	if err != nil {
		log.Printf("link failover disabled (relay UDP address): %v", err)
		return
	}

	var pmu sync.Mutex
	socks := map[string]net.PacketConn{}
	getSock := func(l string) (net.PacketConn, error) {
		pmu.Lock()
		defer pmu.Unlock()
		if c := socks[l]; c != nil {
			return c, nil
		}
		c, err := netbind.ListenOn(l)
		if err != nil {
			return nil, err
		}
		socks[l] = c
		return c, nil
	}
	ping := func(ctx context.Context, l string) (time.Duration, error) {
		c, err := getSock(l)
		if err != nil {
			return 0, err
		}
		d, err := bwest.Ping(ctx, c, addr, linkPingTimout)
		if err != nil {
			// Interface may have vanished or changed address: reopen next time.
			pmu.Lock()
			if socks[l] == c {
				delete(socks, l)
			}
			pmu.Unlock()
			c.Close()
		}
		return d, err
	}

	lm := newLinkMonitor(links, ping, sw.prefer)
	mctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	theMonitorMu.Lock()
	theMonitor, monitorDone, monitorStop = lm, done, cancel
	theMonitorMu.Unlock()
	log.Printf("link failover on: %v (priority order), pinging %s every %v", links, addr, linkPingEvery)
	go func() {
		defer close(done)
		t := time.NewTicker(linkPingEvery)
		defer t.Stop()
		for {
			lm.tick(mctx)
			select {
			case <-mctx.Done():
				sw.restore()
				pmu.Lock()
				for _, c := range socks {
					c.Close()
				}
				pmu.Unlock()
				return
			case <-t.C:
			}
		}
	}()
}

// stopLinkFailover stops the monitor and restores the original routes.
func stopLinkFailover() {
	theMonitorMu.Lock()
	cancel, done := monitorStop, monitorDone
	theMonitorMu.Unlock()
	if cancel == nil {
		return
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
}
