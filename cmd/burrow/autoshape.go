package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"burrow/internal/bwest"
	"burrow/internal/vpn"
)

// Auto-shaping: cap the tunnel's egress rate just below what the path to the
// relay carries, so a sender that outruns the uplink drops its own surplus
// packets (cheap, stale-frame style) instead of filling a bufferbloated queue
// in the modem/router and adding seconds of delay.
//
//	BURROW_EGRESS_MBIT=20   fixed limit in Mbit/s (also a ceiling for auto-shaping)
//	BURROW_AUTOSHAPE=1      measure the path at start-up and after each network
//	                       change, limit = 0.85 x measured capacity
//
// A probe sends up to ~22 MB of UDP to the relay (steps of 1 s from 1 to
// 40 Mbit/s, stopping at the first failing step); typically 10-30 MB.

const (
	shapeFactor   = 0.85
	shapeMinMbit  = 2.0
	shapeMaxMbit  = 100.0
	shapeMaxFall  = 0.5 // never lower the limit by more than half in one step
	shapeProbeMax = 40.0
)

// capacityToLimit turns a measured capacity into an egress limit. prior is the
// limit currently in force (0 = none): the new value is never below prior*0.5,
// so one bad measurement cannot collapse the limit. Result is in [2, 100].
func capacityToLimit(capMbit, prior float64) float64 {
	v := capMbit * shapeFactor
	if prior > 0 && v < prior*shapeMaxFall {
		v = prior * shapeMaxFall
	}
	if v < shapeMinMbit {
		v = shapeMinMbit
	}
	if v > shapeMaxMbit {
		v = shapeMaxMbit
	}
	return v
}

// relayUDPAddr is the relay's UDP endpoint: same host and port as the
// WebSocket relay URL (BURROW_UDP_RELAY_PORT overrides), like the data path.
func relayUDPAddr(relayURL string) (*net.UDPAddr, error) {
	if os.Getenv("BURROW_UDP_RELAY") == "0" {
		return nil, fmt.Errorf("UDP relay disabled")
	}
	u, err := url.Parse(relayURL)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("bad relay URL")
	}
	port := u.Port()
	if port == "" {
		port = "8443"
	}
	if p := os.Getenv("BURROW_UDP_RELAY_PORT"); p != "" {
		port = p
	}
	return net.ResolveUDPAddr("udp4", net.JoinHostPort(u.Hostname(), port))
}

type shaper struct {
	mu        sync.Mutex
	set       func(float64) // applies a limit
	probe     func(ctx context.Context) (bwest.Result, error)
	manualMax float64 // BURROW_EGRESS_MBIT, 0 = none
	current   float64 // limit in force (0 = off)

	enabled   bool
	probing   bool
	lastRun   time.Time
	lastCap   float64
	lastErr   string
	runs      int
	bind      *vpn.HybridBind
	netChange int
}

var theShaper shaper

// egressSetting is the manual limit: the environment wins over the saved setting.
func egressSetting(cfg ClientConfig) string {
	if v := strings.TrimSpace(os.Getenv("BURROW_EGRESS_MBIT")); v != "" {
		return v
	}
	if cfg.EgressMbit > 0 {
		return strconv.FormatFloat(cfg.EgressMbit, 'f', -1, 64)
	}
	return ""
}

// reloadEgressLimit applies a changed setting to the running tunnel.
func reloadEgressLimit() {
	f, err := strconv.ParseFloat(egressSetting(loadConfig()), 64)
	if err != nil || f < 0 {
		f = 0
	}
	s := &theShaper
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.set == nil {
		return
	}
	s.manualMax = f
	if s.enabled && s.lastCap > 0 {
		s.apply(capacityToLimit(s.lastCap, 0))
	} else {
		s.apply(f)
	}
}

// apply sets the limit, honouring the manual ceiling.
func (s *shaper) apply(mbit float64) {
	if s.manualMax > 0 && (mbit == 0 || mbit > s.manualMax) {
		mbit = s.manualMax
	}
	s.current = mbit
	s.set(mbit)
}

// runOnce probes and updates the limit. Probe failure (relay UDP unreachable)
// is silent: the previous limit stays.
func (s *shaper) runOnce(ctx context.Context) {
	s.mu.Lock()
	s.probing = true
	s.mu.Unlock()
	res, err := s.probe(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.probing = false
	s.lastRun = time.Now()
	s.runs++
	if err != nil || res.CapacityMbit <= 0 {
		if err != nil {
			s.lastErr = err.Error()
		} else {
			s.lastErr = "no capacity measured"
		}
		return
	}
	s.lastErr = ""
	s.lastCap = res.CapacityMbit
	prev := s.current
	s.apply(capacityToLimit(res.CapacityMbit, prev))
	if s.current != prev {
		log.Printf("autoshape: capacity %.1f Mbit/s -> egress limit %.1f Mbit/s", res.CapacityMbit, s.current)
	}
}

func realProbe(relayURL string) func(ctx context.Context) (bwest.Result, error) {
	return func(ctx context.Context) (bwest.Result, error) {
		addr, err := relayUDPAddr(relayURL)
		if err != nil {
			return bwest.Result{}, err
		}
		pc, err := net.ListenPacket("udp4", ":0")
		if err != nil {
			return bwest.Result{}, err
		}
		defer pc.Close()
		cfg := bwest.Defaults(bwest.Config{StepDur: time.Second, Cooldown: 300 * time.Millisecond, NoRetry: true}, shapeProbeMax)
		pctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		return bwest.Probe(pctx, pc, addr, cfg, nil)
	}
}

// localSource returns the local IP the OS would use to reach addr (no packet
// is sent); a change means the network changed.
func localSource(addr *net.UDPAddr) string {
	c, err := net.DialUDP("udp4", nil, addr)
	if err != nil {
		return ""
	}
	defer c.Close()
	return c.LocalAddr().String()
}

// startAutoShape applies BURROW_EGRESS_MBIT and, with BURROW_AUTOSHAPE=1, probes
// now and after every network change. It returns immediately.
func startAutoShape(ctx context.Context, bind *vpn.HybridBind, relayURL string) {
	s := &theShaper
	s.mu.Lock()
	s.bind = bind
	s.set = bind.SetEgressLimit
	s.probe = realProbe(relayURL)
	cfg := loadConfig()
	if v := egressSetting(cfg); v != "" {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || f < 0 {
			log.Printf("BURROW_EGRESS_MBIT=%q ignored (want Mbit/s >= 0)", v)
		} else {
			s.manualMax = f
			s.apply(f)
			if f > 0 {
				log.Printf("egress limit %.1f Mbit/s (BURROW_EGRESS_MBIT)", f)
			}
		}
	}
	s.enabled = os.Getenv("BURROW_AUTOSHAPE") == "1" || cfg.AutoShape
	s.mu.Unlock()
	if !s.enabled {
		return
	}
	log.Printf("autoshape on: probing the relay path at start and after network changes (~10-30 MB each)")
	go func() {
		addr, err := relayUDPAddr(relayURL)
		if err != nil {
			s.mu.Lock()
			s.lastErr = err.Error()
			s.mu.Unlock()
			return
		}
		time.Sleep(3 * time.Second) // let the tunnel come up first
		s.runOnce(ctx)
		last := localSource(addr)
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		var pending string
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			cur := localSource(addr)
			if cur == "" || cur == last {
				pending = ""
				continue
			}
			// Changed: act once the new address has been stable for one more tick.
			if pending != cur {
				pending = cur
				continue
			}
			last, pending = cur, ""
			s.mu.Lock()
			s.netChange++
			s.mu.Unlock()
			log.Printf("autoshape: network change (%s), re-measuring", cur)
			s.runOnce(ctx)
		}
	}()
}

// ShaperState describes the egress limiter for the status page.
func ShaperState() map[string]any {
	s := &theShaper
	s.mu.Lock()
	defer s.mu.Unlock()
	m := map[string]any{
		"autoshape":      s.enabled,
		"probing":        s.probing,
		"limit_mbit":     s.current,
		"manual_mbit":    s.manualMax,
		"probe_runs":     s.runs,
		"network_change": s.netChange,
	}
	if s.lastCap > 0 {
		m["measured_capacity_mbit"] = s.lastCap
	}
	if !s.lastRun.IsZero() {
		m["last_probe"] = s.lastRun.Format(time.RFC3339)
	}
	if s.lastErr != "" {
		m["last_error"] = s.lastErr
	}
	if s.bind != nil {
		d, l := s.bind.EgressStats()
		m["dropped_packets"], m["limited_packets"] = d, l
	}
	return m
}
