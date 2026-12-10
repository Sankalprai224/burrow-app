// transport_probe pushes timestamped packets A -> B through two real HybridBind
// instances over the real relay (no WireGuard, no TUN, no root) and records each
// packet's one-way delay. A and B live in one process, so the clock is shared and
// delay is exact. It also samples kernel TCP state for the relay connections.
//
//	go run ./benchmark/transport_probe -impl old|new -rate 6 -dur 20
//
// The relay URL is read from ~/.burrow/config.json (never printed).
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	oldvpn "burrow/benchmark/transport_probe/oldvpn"
	"burrow/internal/relaytoken"
	newvpn "burrow/internal/vpn"
)

type bind interface {
	Send([][]byte, conn.Endpoint) error
	Receive([][]byte, []int, []conn.Endpoint) (int, error)
	Shutdown()
}

type sample struct {
	seq   uint64
	recv  time.Time
	delay time.Duration
}

var noUDP [2]bool

// tokenSigner, when set, mints a relay token for each test key (local testing
// against a relay started with the matching RELAY_TOKEN_PUBKEY).
var tokenSigner ed25519.PrivateKey

func tokOpt(k [32]byte) []newvpn.Option {
	if tokenSigner == nil {
		return nil
	}
	return []newvpn.Option{newvpn.WithRelayToken(relaytoken.Encode(relaytoken.Mint(tokenSigner, k, time.Minute, time.Now())))}
}

func setUDP(off bool) {
	if off {
		os.Setenv("BURROW_UDP_RELAY", "0")
	} else {
		os.Unsetenv("BURROW_UDP_RELAY")
	}
}

func mk(impl, relay string) (a, b bind, epToB conn.Endpoint, err error) {
	var ka, kb [32]byte
	rand.Read(ka[:])
	rand.Read(kb[:])
	switch impl {
	case "old":
		x, e1 := oldvpn.NewHybridBind(0, relay, hex.EncodeToString(ka[:]))
		y, e2 := oldvpn.NewHybridBind(0, relay, hex.EncodeToString(kb[:]))
		if e1 != nil || e2 != nil {
			return nil, nil, nil, fmt.Errorf("%v %v", e1, e2)
		}
		return x, y, &oldvpn.RelayEndpoint{Key: kb}, nil
	default:
		setUDP(noUDP[0])
		x, e1 := newvpn.NewHybridBind(0, relay, hex.EncodeToString(ka[:]), tokOpt(ka)...)
		setUDP(noUDP[1])
		y, e2 := newvpn.NewHybridBind(0, relay, hex.EncodeToString(kb[:]), tokOpt(kb)...)
		setUDP(false)
		time.Sleep(2 * time.Second) // let UDP registration finish
		if e1 != nil || e2 != nil {
			return nil, nil, nil, fmt.Errorf("%v %v", e1, e2)
		}
		// wireguard-go calls Close() then Open() on Up(); mimic it
		_ = x.Close()
		_, _, _ = x.Open(0)
		_ = y.Close()
		_, _, _ = y.Open(0)
		x.AddRelayPeer(kb)
		y.AddRelayPeer(ka)
		return x, y, &newvpn.RelayEndpoint{Key: kb}, nil
	}
}

var reRetr = regexp.MustCompile(`retrans:(\d+)/(\d+)`)
var reRtt = regexp.MustCompile(`\brtt:([\d.]+)/`)
var reCwnd = regexp.MustCompile(`cwnd:(\d+)`)

type tcpStat struct {
	sendq, retrans int
	rtt            float64
	cwnd           int
}

func sampleTCP(dstPort string) tcpStat {
	out, err := exec.Command("ss", "-tinH", "state", "established", "dport", "=", ":"+dstPort).Output()
	var st tcpStat
	if err != nil {
		return st
	}
	for _, ln := range strings.Split(string(out), "\n") {
		f := strings.Fields(ln)
		if len(f) >= 4 && !strings.HasPrefix(ln, "\t") && !strings.HasPrefix(ln, " ") {
			if q, e := strconv.Atoi(f[1]); e == nil && q > st.sendq {
				st.sendq = q
			}
		}
		if m := reRetr.FindStringSubmatch(ln); m != nil {
			n, _ := strconv.Atoi(m[2])
			st.retrans += n
		}
		if m := reRtt.FindStringSubmatch(ln); m != nil {
			v, _ := strconv.ParseFloat(m[1], 64)
			if v > st.rtt {
				st.rtt = v
			}
		}
		if m := reCwnd.FindStringSubmatch(ln); m != nil {
			v, _ := strconv.Atoi(m[1])
			if v > st.cwnd {
				st.cwnd = v
			}
		}
	}
	return st
}

func pct(d []time.Duration, p float64) time.Duration {
	if len(d) == 0 {
		return 0
	}
	return d[int(float64(len(d)-1)*p)]
}

func main() {
	impl := flag.String("impl", "new", "old|new")
	rate := flag.Float64("rate", 6, "Mbit/s offered load")
	size := flag.Int("size", 1200, "payload bytes")
	dur := flag.Duration("dur", 20*time.Second, "test duration")
	series := flag.Bool("series", false, "print per-second time series")
	relayFlag := flag.String("relay", "", "relay URL (default: from ~/.burrow/config.json)")
	noUDPA := flag.Bool("no-udp-a", false, "sender uses the WebSocket relay only")
	tokenSeed := flag.String("token-seed", "", "base64 signing seed: mint relay tokens (local testing only)")
	noUDPB := flag.Bool("no-udp-b", false, "receiver uses the WebSocket relay only")
	rate2 := flag.Float64("rate2", 0, "if >0: second phase offered load (Mbit/s), run right after phase 1")
	dur2 := flag.Duration("dur2", 15*time.Second, "second phase duration")
	flag.Parse()

	h, _ := os.UserHomeDir()
	raw, err := os.ReadFile(filepath.Join(h, ".burrow", "config.json"))
	if err != nil {
		fmt.Println("cannot read ~/.burrow/config.json:", err)
		os.Exit(1)
	}
	var cfg struct {
		Relay string `json:"relay_url"`
	}
	json.Unmarshal(raw, &cfg)
	u := cfg.Relay
	if *relayFlag != "" {
		u = *relayFlag
	}
	port := "8443"

	if *tokenSeed != "" {
		k, err := relaytoken.ParsePrivateSeed(*tokenSeed)
		if err != nil {
			fmt.Println("token-seed:", err)
			os.Exit(2)
		}
		tokenSigner = k
	}
	noUDP = [2]bool{*noUDPA, *noUDPB}
	a, b, epB, err := mk(*impl, u)
	if err != nil {
		fmt.Println("setup:", err)
		os.Exit(1)
	}
	defer a.Shutdown()
	defer b.Shutdown()
	time.Sleep(1500 * time.Millisecond) // let both registrations land

	var mu sync.Mutex
	var got []sample
	go func() {
		pk := [][]byte{make([]byte, 4096)}
		sz := []int{0}
		eps := make([]conn.Endpoint, 1)
		for {
			n, err := b.Receive(pk, sz, eps)
			if err != nil || n == 0 {
				return
			}
			if sz[0] < 16 {
				continue
			}
			now := time.Now()
			ts := int64(binary.BigEndian.Uint64(pk[0][0:8]))
			seq := binary.BigEndian.Uint64(pk[0][8:16])
			mu.Lock()
			got = append(got, sample{seq, now, now.Sub(time.Unix(0, ts))})
			mu.Unlock()
		}
	}()

	type tick struct {
		t  time.Duration
		st tcpStat
	}
	var ticks []tick
	stopSS := make(chan struct{})
	start := time.Now()
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-stopSS:
				return
			case <-t.C:
				ticks = append(ticks, tick{time.Since(start), sampleTCP(port)})
			}
		}
	}()

	pkt := make([]byte, *size)
	interval := time.Duration(float64(*size*8) / (*rate * 1e6) * 1e9)
	var sent uint64
	var boundarySeq uint64
	var phase2Start time.Time
	runPhase := func(r float64, d time.Duration) {
		iv := time.Duration(float64(*size*8) / (r * 1e6) * 1e9)
		nx := time.Now()
		en := nx.Add(d)
		for time.Now().Before(en) {
			binary.BigEndian.PutUint64(pkt[0:8], uint64(time.Now().UnixNano()))
			binary.BigEndian.PutUint64(pkt[8:16], sent)
			_ = a.Send([][]byte{pkt}, epB)
			sent++
			nx = nx.Add(iv)
			if dl := time.Until(nx); dl > 0 {
				time.Sleep(dl)
			}
		}
	}
	_ = interval
	runPhase(*rate, *dur)
	boundarySeq = sent
	phase2Start = time.Now()
	if *rate2 > 0 {
		runPhase(*rate2, *dur2)
	}
	time.Sleep(3 * time.Second) // drain
	close(stopSS)

	mu.Lock()
	defer mu.Unlock()
	delays := make([]time.Duration, 0, len(got))
	buckets := map[int][]time.Duration{}
	for _, s := range got {
		delays = append(delays, s.delay)
		buckets[int(s.recv.Sub(start)/time.Second)] = append(buckets[int(s.recv.Sub(start)/time.Second)], s.delay)
	}
	sort.Slice(delays, func(i, j int) bool { return delays[i] < delays[j] })
	loss := 100 * (1 - float64(len(got))/float64(sent))
	stalls := 0
	for _, v := range buckets {
		m := time.Duration(0)
		for _, d := range v {
			if d > m {
				m = d
			}
		}
		if m > 500*time.Millisecond {
			stalls++
		}
	}
	maxSendQ, maxRetr := 0, 0
	for _, t := range ticks {
		if t.st.sendq > maxSendQ {
			maxSendQ = t.st.sendq
		}
		if t.st.retrans > maxRetr {
			maxRetr = t.st.retrans
		}
	}
	ms := func(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }
	mode := ""
	if nb, ok := a.(*newvpn.HybridBind); ok {
		mode = " A=" + nb.RelayMode() + " B=" + b.(*newvpn.HybridBind).RelayMode()
	}
	fmt.Printf("RESULT%s impl=%s rate=%.0fM sent=%d recv=%d loss=%.1f%% p50=%.0f p95=%.0f p99=%.0f max=%.0f ms  secs>500ms=%d  maxSendQ=%dB retrans=%d\n",
		mode, *impl, *rate, sent, len(got), loss, ms(pct(delays, .5)), ms(pct(delays, .95)), ms(pct(delays, .99)), ms(pct(delays, 1)), stalls, maxSendQ, maxRetr)
	if *rate2 > 0 {
		// phase 2 analysed by SEND time: how long until latency returns to normal?
		per := map[int][]time.Duration{}
		for _, sm := range got {
			if sm.seq < boundarySeq {
				continue
			}
			sendT := sm.recv.Add(-sm.delay)
			k := int(sendT.Sub(phase2Start) / time.Second)
			per[k] = append(per[k], sm.delay)
		}
		perSent := float64(*rate2*1e6) / 8 / float64(*size)
		fmt.Printf("  phase2 (%.0f Mbit/s right after %.0f Mbit/s), by send second: sec  recv%%   p50   max\n", *rate2, *rate)
		recovered := -1
		for k := 0; k < int(*dur2/time.Second); k++ {
			v := per[k]
			sort.Slice(v, func(i, j int) bool { return v[i] < v[j] })
			fmt.Printf("    %3d  %5.0f %6.0f %6.0f\n", k, 100*float64(len(v))/perSent, ms(pct(v, .5)), ms(pct(v, 1)))
			if recovered < 0 && len(v) > 0 && ms(pct(v, .5)) < 150 && ms(pct(v, 1)) < 300 {
				recovered = k
			}
		}
		fmt.Printf("  recovery: first normal second after overload = %d s\n", recovered)
	}
	if *series {
		fmt.Println("  sec  n    p50   max  | sendQ  rtt   cwnd retrans")
		for sec := 0; sec <= int(*dur/time.Second)+3; sec++ {
			v := buckets[sec]
			sort.Slice(v, func(i, j int) bool { return v[i] < v[j] })
			var st tcpStat
			for _, t := range ticks {
				if int(t.t/time.Second) == sec+0 || int(t.t/time.Second) == sec+1 {
					st = t.st
					break
				}
			}
			fmt.Printf("  %3d %4d %6.0f %6.0f | %6d %5.0f %4d %5d\n", sec, len(v), ms(pct(v, .5)), ms(pct(v, 1)), st.sendq, st.rtt, st.cwnd, st.retrans)
		}
	}
}
