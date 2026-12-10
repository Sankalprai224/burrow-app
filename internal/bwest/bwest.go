// Package bwest measures how much traffic a network path can carry before it
// starts to queue or drop, and turns that into a safe streaming bitrate.
//
// It is an active probe, not a passive estimator: the sender ramps through a
// series of paced UDP rates; the receiver reports, per step, how many packets
// arrived and how much their one-way delay grew. A step "passes" while loss is
// low and delay stays flat. The highest passing step is the usable capacity.
//
// One-way delay uses two unsynchronised clocks, so only DIFFERENCES are used
// (delay of a packet minus the smallest delay seen in the whole run). Constant
// clock offset cancels out.
package bwest

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

const (
	magic    = 0x5342
	tData    = 1
	tEnd     = 2
	tReport  = 3
	tHello   = 4
	tHelloOK = 5

	hdrLen    = 16 // magic u16, type u8, step u8, seq u32, sendNs i64
	reportLen = 4 + 4 + 4*8
	// MinPkt is the smallest allowed probe size (must fit the header).
	MinPkt = 64
)

// ---------------------------------------------------------------- server

// Limits protecting a Responder that listens on the open internet without
// authentication.
const (
	MaxSessions       = 64              // concurrent client sessions
	SessionIdle       = 2 * time.Minute // a silent session is dropped after this
	MaxSamplesPerStep = 200000          // one-way-delay samples kept per step
	MaxSamplesSession = 400000          // ...and per session over all steps
	MaxStepsPerSess   = 32              // distinct steps per session
	ctrlPerSec        = 20              // HELLO/END accepted per source IP per second
	maxRateEntries    = 10000           // size of the per-IP rate table
	sweepEvery        = time.Second     // how often idle sessions are looked for
)

type stepStat struct {
	n    int
	owds []int64
}

type session struct {
	steps   map[uint8]*stepStat
	samples int
	gmin    int64
	have    bool
	last    time.Time
}

type rateWin struct {
	sec int64
	n   int
}

// Responder is the server side of the probe protocol, independent of the
// socket it runs on. All methods are safe for concurrent use.
//
// Replies are never larger than 10x the request that triggers them (HELLO 4 ->
// 4 bytes, END 4 -> 40 bytes) and only go to a source that sent a valid request,
// so a spoofed source cannot use it as an amplifier.
type Responder struct {
	mu        sync.Mutex
	sessions  map[string]*session
	rate      map[netip.Addr]*rateWin
	lastSweep time.Time

	// Counters (informational).
	Refused atomic.Int64 // requests ignored because of a limit
}

// NewResponder returns an empty responder.
func NewResponder() *Responder {
	return &Responder{sessions: map[string]*session{}, rate: map[netip.Addr]*rateWin{}}
}

// Sessions is the number of live sessions.
func (r *Responder) Sessions() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.sessions)
}

func addrIP(a net.Addr) (netip.Addr, bool) {
	if u, ok := a.(*net.UDPAddr); ok {
		ip, ok := netip.AddrFromSlice(u.IP)
		return ip.Unmap(), ok
	}
	if ap, err := netip.ParseAddrPort(a.String()); err == nil {
		return ap.Addr().Unmap(), true
	}
	return netip.Addr{}, false
}

// allow applies the per-IP limit to HELLO/END. Caller holds r.mu.
func (r *Responder) allow(ip netip.Addr, now time.Time) bool {
	sec := now.Unix()
	w := r.rate[ip]
	if w == nil {
		if len(r.rate) >= maxRateEntries {
			return false
		}
		w = &rateWin{sec: sec}
		r.rate[ip] = w
	}
	if w.sec != sec {
		w.sec, w.n = sec, 0
	}
	w.n++
	return w.n <= ctrlPerSec
}

// sweep drops idle sessions and old rate windows. Caller holds r.mu.
func (r *Responder) sweep(now time.Time) {
	if now.Sub(r.lastSweep) < sweepEvery {
		return
	}
	r.lastSweep = now
	for k, s := range r.sessions {
		if now.Sub(s.last) > SessionIdle {
			delete(r.sessions, k)
		}
	}
	if len(r.rate) > 0 {
		sec := now.Unix()
		for ip, w := range r.rate {
			if w.sec < sec-1 {
				delete(r.rate, ip)
			}
		}
	}
}

// Handle processes one datagram. pkt is not retained. reply is called (at most
// once, before Handle returns) with bytes to send back to from; the slice is
// only valid during the call.
func (r *Responder) Handle(pkt []byte, from net.Addr, now time.Time, reply func([]byte)) {
	if len(pkt) < 4 || binary.BigEndian.Uint16(pkt[0:2]) != magic {
		return
	}
	typ, step := pkt[2], pkt[3]
	key := from.String()

	r.mu.Lock()
	defer r.mu.Unlock()
	r.sweep(now)

	switch typ {
	case tHello:
		ip, ok := addrIP(from)
		if !ok || !r.allow(ip, now) {
			r.Refused.Add(1)
			return
		}
		if _, exists := r.sessions[key]; !exists && len(r.sessions) >= MaxSessions {
			r.Refused.Add(1)
			return
		}
		r.sessions[key] = &session{steps: map[uint8]*stepStat{}, last: now}
		// The echoed byte lets Ping tell its own answer from a stale one.
		out := [4]byte{0, 0, tHelloOK, step}
		binary.BigEndian.PutUint16(out[0:2], magic)
		reply(out[:])
	case tData:
		s := r.sessions[key]
		if s == nil || len(pkt) < hdrLen {
			return
		}
		s.last = now
		st := s.steps[step]
		if st == nil {
			if len(s.steps) >= MaxStepsPerSess {
				r.Refused.Add(1)
				return
			}
			st = &stepStat{}
			s.steps[step] = st
		}
		owd := now.UnixNano() - int64(binary.BigEndian.Uint64(pkt[8:16]))
		if !s.have || owd < s.gmin {
			s.gmin, s.have = owd, true
		}
		st.n++
		if len(st.owds) < MaxSamplesPerStep && s.samples < MaxSamplesSession {
			st.owds = append(st.owds, owd)
			s.samples++
		}
	case tEnd:
		s := r.sessions[key]
		if s == nil {
			return
		}
		ip, ok := addrIP(from)
		if !ok || !r.allow(ip, now) {
			r.Refused.Add(1)
			return
		}
		s.last = now
		reply(buildReport(s, step))
	}
}

// Serve answers probes on pc until ctx is cancelled.
func Serve(ctx context.Context, pc net.PacketConn) error {
	r := NewResponder()
	buf := make([]byte, 65536)
	for {
		if ctx.Err() != nil {
			return nil
		}
		_ = pc.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, addr, err := pc.ReadFrom(buf)
		now := time.Now()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		r.Handle(buf[:n], addr, now, func(b []byte) { _, _ = pc.WriteTo(b, addr) })
	}
}

func buildReport(s *session, step uint8) []byte {
	out := make([]byte, reportLen)
	binary.BigEndian.PutUint16(out[0:2], magic)
	out[2], out[3] = tReport, step
	st := s.steps[step]
	var n uint32
	var mn, p50, p95 int64
	if st != nil && len(st.owds) > 0 {
		n = uint32(st.n)
		d := append([]int64(nil), st.owds...)
		sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
		mn, p50, p95 = d[0], d[len(d)/2], d[len(d)*95/100]
	}
	binary.BigEndian.PutUint32(out[4:8], n)
	binary.BigEndian.PutUint64(out[8:16], uint64(mn))
	binary.BigEndian.PutUint64(out[16:24], uint64(p50))
	binary.BigEndian.PutUint64(out[24:32], uint64(p95))
	binary.BigEndian.PutUint64(out[32:40], uint64(s.gmin))
	return out
}

// ---------------------------------------------------------------- client

// Config controls a probe run. Zero values get defaults from Defaults().
type Config struct {
	Rates        []float64     // offered rates in Mbit/s, ascending
	StepDur      time.Duration // how long each rate is held
	Cooldown     time.Duration // quiet time after each step so queues drain
	PktSize      int           // UDP payload bytes (keep under path MTU - overhead)
	MaxLoss      float64       // a step fails above this loss fraction
	MaxInflation time.Duration // ...or when p95 delay grows this much over baseline
	Safety       float64       // recommended = capacity * Safety
	NoRetry      bool          // stop at the first failing step instead of retrying it once
}

// Defaults fills unset fields. maxMbit caps the ramp.
func Defaults(c Config, maxMbit float64) Config {
	if len(c.Rates) == 0 {
		base := []float64{1, 2, 3, 4, 6, 8, 10, 12, 16, 20, 24, 32, 40, 50, 64, 80, 100}
		for _, r := range base {
			if maxMbit <= 0 || r <= maxMbit {
				c.Rates = append(c.Rates, r)
			}
		}
	}
	if c.StepDur == 0 {
		c.StepDur = 2 * time.Second
	}
	if c.Cooldown == 0 {
		c.Cooldown = 600 * time.Millisecond
	}
	if c.PktSize == 0 {
		c.PktSize = 1200
	}
	if c.PktSize < MinPkt {
		c.PktSize = MinPkt
	}
	if c.MaxLoss == 0 {
		c.MaxLoss = 0.02
	}
	if c.MaxInflation == 0 {
		c.MaxInflation = 40 * time.Millisecond
	}
	if c.Safety == 0 {
		c.Safety = 0.7
	}
	return c
}

// StepResult is the outcome of one offered rate.
type StepResult struct {
	OfferedMbit   float64
	Sent, Recv    int
	Loss          float64
	DeliveredMbit float64
	InflationP50  time.Duration
	InflationP95  time.Duration
	OK            bool
	Why           string // why it failed
}

// Result summarises a run.
type Result struct {
	Steps           []StepResult
	CapacityMbit    float64 // highest delivered rate among passing steps
	AtLeast         bool    // true when every step passed (real limit is higher)
	RecommendedMbit float64
	BaselineOWD     time.Duration // smallest one-way delay seen (clock-offset included; informational)
}

// Probe runs the ramp against a server started with Serve. progress, if
// non-nil, is called after each step.
func Probe(ctx context.Context, pc net.PacketConn, server net.Addr, cfg Config, progress func(StepResult)) (Result, error) {
	cfg = Defaults(cfg, 0)
	var res Result
	if err := hello(ctx, pc, server); err != nil {
		return res, err
	}
	var gmin int64
	var haveG bool
	failed := false
	step := uint8(0)
	for _, rate := range cfg.Rates {
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		sr, g, err := runStep(ctx, pc, server, cfg, step, rate)
		step++
		if err != nil {
			return res, err
		}
		if !haveG || g < gmin {
			gmin, haveG = g, true
		}
		// A single bad step can be a hiccup; retry the same rate once.
		if !sr.OK && !cfg.NoRetry {
			sr2, g2, err := runStep(ctx, pc, server, cfg, step, rate)
			step++
			if err != nil {
				return res, err
			}
			if g2 < gmin {
				gmin = g2
			}
			if sr2.OK || sr2.DeliveredMbit > sr.DeliveredMbit {
				sr = sr2
			}
		}
		if progress != nil {
			progress(sr)
		}
		res.Steps = append(res.Steps, sr)
		if sr.OK && sr.DeliveredMbit > res.CapacityMbit {
			res.CapacityMbit = sr.DeliveredMbit
		}
		if !sr.OK {
			failed = true
			break
		}
	}
	res.AtLeast = !failed
	if res.CapacityMbit == 0 && failed && len(res.Steps) > 0 {
		// Even the first rate failed: report what actually got through.
		res.CapacityMbit = res.Steps[0].DeliveredMbit
	}
	res.RecommendedMbit = res.CapacityMbit * cfg.Safety
	res.BaselineOWD = time.Duration(gmin)
	return res, nil
}

// Ping measures the round-trip time to a Responder with one HELLO/HELLOOK
// exchange (4 bytes each way). It fails after timeout without an answer.
func Ping(ctx context.Context, pc net.PacketConn, server net.Addr, timeout time.Duration) (time.Duration, error) {
	nonce := byte(pingSeq.Add(1))
	req := []byte{0, 0, tHello, nonce}
	binary.BigEndian.PutUint16(req[0:2], magic)
	buf := make([]byte, 64)
	deadline := time.Now().Add(timeout)
	t0 := time.Now()
	if _, err := pc.WriteTo(req, server); err != nil {
		return 0, err
	}
	for {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		_ = pc.SetReadDeadline(deadline)
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			return 0, fmt.Errorf("no answer from %s within %v", server, timeout)
		}
		if n >= 4 && binary.BigEndian.Uint16(buf[0:2]) == magic && buf[2] == tHelloOK && buf[3] == nonce {
			return time.Since(t0), nil
		}
	}
}

var pingSeq atomic.Uint32

func hello(ctx context.Context, pc net.PacketConn, server net.Addr) error {
	req := []byte{0, 0, tHello, 0}
	binary.BigEndian.PutUint16(req[0:2], magic)
	buf := make([]byte, 2048)
	for try := 0; try < 5; try++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if _, err := pc.WriteTo(req, server); err != nil {
			return err
		}
		_ = pc.SetReadDeadline(time.Now().Add(time.Second))
		for {
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				break
			}
			if n >= 4 && binary.BigEndian.Uint16(buf[0:2]) == magic && buf[2] == tHelloOK {
				return nil
			}
		}
	}
	return fmt.Errorf("no answer from %s (is `burrow-bw serve` running and UDP reachable?)", server)
}

func runStep(ctx context.Context, pc net.PacketConn, server net.Addr, cfg Config, step uint8, mbit float64) (StepResult, int64, error) {
	sr := StepResult{OfferedMbit: mbit}
	pkt := make([]byte, cfg.PktSize)
	binary.BigEndian.PutUint16(pkt[0:2], magic)
	pkt[2], pkt[3] = tData, step
	pps := mbit * 1e6 / 8 / float64(cfg.PktSize)

	start := time.Now()
	sent := 0
	for {
		el := time.Since(start)
		if el >= cfg.StepDur {
			break
		}
		if ctx.Err() != nil {
			return sr, 0, ctx.Err()
		}
		due := int(el.Seconds()*pps) + 1
		for sent < due {
			binary.BigEndian.PutUint32(pkt[4:8], uint32(sent))
			binary.BigEndian.PutUint64(pkt[8:16], uint64(time.Now().UnixNano()))
			if _, err := pc.WriteTo(pkt, server); err != nil {
				return sr, 0, err
			}
			sent++
		}
		time.Sleep(500 * time.Microsecond)
	}
	elapsed := time.Since(start)
	sr.Sent = sent

	// Let queued packets arrive (and the queue drain) before asking.
	select {
	case <-time.After(cfg.Cooldown):
	case <-ctx.Done():
		return sr, 0, ctx.Err()
	}

	rep, err := fetchReport(ctx, pc, server, step)
	if err != nil {
		return sr, 0, err
	}
	sr.Recv = int(rep.n)
	if sent > 0 {
		sr.Loss = 1 - float64(sr.Recv)/float64(sent)
		if sr.Loss < 0 {
			sr.Loss = 0
		}
	}
	sr.DeliveredMbit = float64(sr.Recv) * float64(cfg.PktSize) * 8 / elapsed.Seconds() / 1e6
	sr.InflationP50 = time.Duration(rep.p50 - rep.gmin)
	sr.InflationP95 = time.Duration(rep.p95 - rep.gmin)

	switch {
	case sr.Recv == 0:
		sr.Why = "nothing arrived"
	case sr.Loss > cfg.MaxLoss:
		sr.Why = fmt.Sprintf("loss %.1f%%", sr.Loss*100)
	case sr.InflationP95 > cfg.MaxInflation:
		sr.Why = fmt.Sprintf("queue delay +%d ms", sr.InflationP95.Milliseconds())
	default:
		sr.OK = true
	}
	return sr, rep.gmin, nil
}

type report struct {
	n                   uint32
	min, p50, p95, gmin int64
}

func fetchReport(ctx context.Context, pc net.PacketConn, server net.Addr, step uint8) (report, error) {
	req := []byte{0, 0, tEnd, step}
	binary.BigEndian.PutUint16(req[0:2], magic)
	buf := make([]byte, 2048)
	for try := 0; try < 6; try++ {
		if ctx.Err() != nil {
			return report{}, ctx.Err()
		}
		if _, err := pc.WriteTo(req, server); err != nil {
			return report{}, err
		}
		_ = pc.SetReadDeadline(time.Now().Add(800 * time.Millisecond))
		for {
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				break
			}
			if n >= reportLen && binary.BigEndian.Uint16(buf[0:2]) == magic && buf[2] == tReport && buf[3] == step {
				return report{
					n:    binary.BigEndian.Uint32(buf[4:8]),
					min:  int64(binary.BigEndian.Uint64(buf[8:16])),
					p50:  int64(binary.BigEndian.Uint64(buf[16:24])),
					p95:  int64(binary.BigEndian.Uint64(buf[24:32])),
					gmin: int64(binary.BigEndian.Uint64(buf[32:40])),
				}, nil
			}
		}
	}
	return report{}, errors.New("lost the report for a step (path too lossy to measure?)")
}

// Fixed offers a constant rate for dur on one socket and reports the result.
// A short low-rate warm-up step first gives the server a delay baseline, so
// the queue-delay figure is meaningful even for a single step. Several Fixed
// calls on different sockets can run concurrently (the server keeps one
// session per client address).
func Fixed(ctx context.Context, pc net.PacketConn, server net.Addr, cfg Config, mbit float64, dur time.Duration) (StepResult, error) {
	cfg = Defaults(cfg, 0)
	if err := hello(ctx, pc, server); err != nil {
		return StepResult{}, err
	}
	warm := cfg
	warm.StepDur = 500 * time.Millisecond
	warm.Cooldown = 200 * time.Millisecond
	if _, _, err := runStep(ctx, pc, server, warm, 0, 1); err != nil {
		return StepResult{}, err
	}
	cfg.StepDur = dur
	sr, _, err := runStep(ctx, pc, server, cfg, 1, mbit)
	return sr, err
}
