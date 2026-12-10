package vpn

import (
	"sync"
	"testing"
	"time"
)

// fakeClock lets a test advance time only through the limiter's sleeps.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) adv(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newTestLimiter(mbit float64) (*egressLimiter, *fakeClock) {
	c := &fakeClock{t: time.Unix(1000, 0)}
	l := &egressLimiter{now: c.now, sleep: c.adv}
	l.set(mbit)
	return l, c
}

func TestEgressOffPassesEverything(t *testing.T) {
	var l egressLimiter
	for i := 0; i < 100000; i++ {
		if !l.allow(1400) {
			t.Fatal("dropped while off")
		}
	}
	if d, n := l.dropped.Load(), l.limited.Load(); d != 0 || n != 0 {
		t.Fatal("counters moved while off")
	}
	l.set(10)
	l.set(0)
	if !l.allow(1<<20) || l.limit() != 0 {
		t.Fatal("turning off failed")
	}
}

func TestEgressRateAccuracy(t *testing.T) {
	// Sender offers 1400-byte packets back to back; the paced throughput
	// (virtual time) must be the configured rate.
	l, c := newTestLimiter(8) // 1 MB/s
	start := c.now()
	sent := 0
	for i := 0; i < 5000; i++ {
		if l.allow(1400) {
			sent += 1400
		}
	}
	el := c.now().Sub(start).Seconds()
	got := float64(sent) / el * 8 / 1e6
	if got < 7.6 || got > 8.5 {
		t.Fatalf("paced rate %.2f Mbit/s, want ~8 (sent %d in %.2fs, dropped %d)", got, sent, el, l.dropped.Load())
	}
}

func TestEgressDropsStaleBurst(t *testing.T) {
	// Offering a big burst at once: whatever would wait > 20 ms is dropped
	// instead of queued, so total virtual wait stays bounded.
	// Sleeping is disabled (as if many senders arrive simultaneously), so the
	// debt builds up the way it does under concurrent load.
	l, _ := newTestLimiter(8)
	l.sleep = func(time.Duration) {}
	ok := 0
	for i := 0; i < 1000; i++ {
		if l.allow(1400) {
			ok++
		}
	}
	if l.dropped.Load() == 0 {
		t.Fatal("nothing dropped from a 1000-packet instant burst")
	}
	if ok+int(l.dropped.Load()) != 1000 {
		t.Fatal("accounting mismatch")
	}
	// Admitted bytes are at most burst + 20 ms of rate.
	maxBytes := 3000 + 1e6*0.02 + 1400
	if float64(ok*1400) > maxBytes {
		t.Fatalf("admitted %d bytes, more than %.0f", ok*1400, maxBytes)
	}
}

func TestEgressSmallPacketsNeverDropped(t *testing.T) {
	l, _ := newTestLimiter(2)
	for i := 0; i < 1000; i++ {
		if !l.allow(32) {
			t.Fatal("keepalive-sized packet dropped")
		}
	}
}

func TestEgressRealClockSmoke(t *testing.T) {
	var l egressLimiter
	l.set(16) // 2 MB/s
	start := time.Now()
	sent := 0
	for time.Since(start) < 400*time.Millisecond {
		if l.allow(1200) {
			sent += 1200
		}
		time.Sleep(200 * time.Microsecond)
	}
	got := float64(sent) / time.Since(start).Seconds() * 8 / 1e6
	if got > 18 {
		t.Fatalf("real-clock rate %.1f Mbit/s exceeds 16 limit", got)
	}
}

func TestHybridBindSetEgressLimitRace(t *testing.T) {
	var b HybridBind
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 2000; i++ {
			b.eg.allow(1000)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			b.SetEgressLimit(float64(i % 3 * 50))
		}
	}()
	wg.Wait()
	b.SetEgressLimit(0)
	if b.EgressLimit() != 0 {
		t.Fatal("not off")
	}
}
