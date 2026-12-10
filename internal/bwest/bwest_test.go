package bwest

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"
)

// bottleneck is a UDP proxy that squeezes client->server traffic through a
// fixed-rate link with a drop-tail queue and a fixed propagation delay.
func bottleneck(t *testing.T, server net.Addr, mbit float64, queueBytes int, delay time.Duration) net.Addr {
	t.Helper()
	front, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	back, err := net.DialUDP("udp", nil, server.(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { front.Close(); back.Close() })

	var mu sync.Mutex
	var client net.Addr
	type item struct {
		b   []byte
		dep time.Time
	}
	q := make(chan item, 100000)
	var free time.Time // when the link is next idle
	backlog := 0

	go func() { // client -> server through the link
		buf := make([]byte, 65536)
		for {
			n, a, err := front.ReadFrom(buf)
			if err != nil {
				return
			}
			mu.Lock()
			client = a
			now := time.Now()
			if free.Before(now) {
				free = now
				backlog = 0
			} else {
				backlog = int(free.Sub(now).Seconds() * mbit * 1e6 / 8)
			}
			if backlog+n > queueBytes {
				mu.Unlock()
				continue // tail drop
			}
			free = free.Add(time.Duration(float64(n) * 8 / (mbit * 1e6) * 1e9))
			dep := free.Add(delay)
			mu.Unlock()
			q <- item{append([]byte(nil), buf[:n]...), dep}
		}
	}()
	go func() {
		for it := range q {
			time.Sleep(time.Until(it.dep))
			_, _ = back.Write(it.b)
		}
	}()
	go func() { // server -> client, unconstrained
		buf := make([]byte, 65536)
		for {
			n, err := back.Read(buf)
			if err != nil {
				return
			}
			mu.Lock()
			c := client
			mu.Unlock()
			if c != nil {
				_, _ = front.WriteTo(buf[:n], c)
			}
		}
	}()
	return front.LocalAddr()
}

func runProbe(t *testing.T, link float64, queue int) Result {
	t.Helper()
	spc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); spc.Close() })
	go Serve(ctx, spc)

	paddr := bottleneck(t, spc.LocalAddr(), link, queue, 5*time.Millisecond)
	cpc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cpc.Close()
	cfg := Config{StepDur: 800 * time.Millisecond, Cooldown: 300 * time.Millisecond}
	res, err := Probe(ctx, cpc, paddr, Defaults(cfg, 40), nil)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestFindsBottleneck(t *testing.T) {
	// 8 Mbit/s link, 30 KB queue (30 ms at link rate).
	res := runProbe(t, 8, 30000)
	for _, s := range res.Steps {
		t.Logf("offered %5.1f delivered %5.2f loss %4.1f%% infl95 %3d ms ok=%v %s",
			s.OfferedMbit, s.DeliveredMbit, s.Loss*100, s.InflationP95.Milliseconds(), s.OK, s.Why)
	}
	t.Logf("capacity %.2f recommended %.2f atLeast=%v", res.CapacityMbit, res.RecommendedMbit, res.AtLeast)
	if res.AtLeast {
		t.Fatal("should have found a limit")
	}
	if res.CapacityMbit < 5.5 || res.CapacityMbit > 8.5 {
		t.Fatalf("capacity %.2f not near 8 Mbit/s", res.CapacityMbit)
	}
	if res.RecommendedMbit >= res.CapacityMbit {
		t.Fatal("recommendation must be below capacity")
	}
}

func TestFastPathReportsAtLeast(t *testing.T) {
	// Link far above the ramp's top step: every step passes.
	res := runProbe(t, 500, 1<<20)
	if !res.AtLeast {
		t.Fatalf("expected AtLeast, steps=%+v", res.Steps)
	}
	if res.CapacityMbit < 30 {
		t.Fatalf("capacity %.2f too low for a clean path", res.CapacityMbit)
	}
}

func TestNoServer(t *testing.T) {
	c, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer c.Close()
	dead, _ := net.ResolveUDPAddr("udp", "127.0.0.1:9") // nothing listening
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if _, err := Probe(ctx, c, dead, Config{}, nil); err == nil {
		t.Fatal("expected error with no server")
	}
}

func TestBufferbloatCaughtByDelay(t *testing.T) {
	// Huge queue: the link never drops, it just gets slow. Delay must flag it.
	res := runProbe(t, 8, 400000)
	last := res.Steps[len(res.Steps)-1]
	if last.OK || last.Loss > 0.02 {
		t.Fatalf("expected a delay-driven failure, got %+v", last)
	}
	if res.CapacityMbit < 5.5 || res.CapacityMbit > 8.5 {
		t.Fatalf("capacity %.2f not near 8", res.CapacityMbit)
	}
}

func bothAtOnce(t *testing.T, sharedLink bool) float64 {
	t.Helper()
	spc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); spc.Close() })
	go Serve(ctx, spc)

	var addrs [2]net.Addr
	addrs[0] = bottleneck(t, spc.LocalAddr(), 6, 30000, 5*time.Millisecond)
	if sharedLink {
		addrs[1] = addrs[0] // same bottleneck
	} else {
		addrs[1] = bottleneck(t, spc.LocalAddr(), 6, 30000, 5*time.Millisecond)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	var sum float64
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c, _ := net.ListenPacket("udp", "127.0.0.1:0")
			defer c.Close()
			r, err := Fixed(ctx, c, addrs[i], Config{Cooldown: 300 * time.Millisecond}, 5.4, 2*time.Second)
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			sum += r.DeliveredMbit
			mu.Unlock()
		}(i)
	}
	wg.Wait()
	return sum
}

func TestIndependentLinksAddUp(t *testing.T) {
	if got := bothAtOnce(t, false); got < 9.5 {
		t.Fatalf("two independent 6 Mbit/s links delivered only %.1f", got)
	}
}

func TestSharedBottleneckDoesNotAdd(t *testing.T) {
	if got := bothAtOnce(t, true); got > 7 {
		t.Fatalf("one shared 6 Mbit/s link delivered %.1f", got)
	}
}
