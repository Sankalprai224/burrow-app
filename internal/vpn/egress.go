package vpn

import (
	"sync"
	"sync/atomic"
	"time"
)

// egressMaxWait is how long a packet may be delayed by the egress limiter. A
// packet that would wait longer is dropped: for live video a stale packet is
// worth less than a lost one, and a deep queue is exactly what auto-shaping
// exists to avoid.
const egressMaxWait = 20 * time.Millisecond

// egressSmall packets (WireGuard handshakes and keepalives) are charged to the
// bucket but never dropped, so the session survives a tight limit.
const egressSmall = 150

// egressLimiter is a token bucket in bytes. The zero value is "off".
type egressLimiter struct {
	rate atomic.Int64 // bytes/s; 0 = off (fast path, no lock)

	mu     sync.Mutex
	tokens float64 // bytes; negative = debt that the sender has been told to sleep off
	burst  float64
	last   time.Time

	dropped atomic.Int64 // packets dropped because the wait would be too long
	limited atomic.Int64 // packets that were delayed to fit the rate

	now   func() time.Time // test hooks
	sleep func(time.Duration)
}

func (l *egressLimiter) set(mbit float64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if mbit <= 0 {
		l.rate.Store(0)
		return
	}
	r := mbit * 1e6 / 8
	l.burst = r * 0.005 // 5 ms of line rate
	if l.burst < 3000 {
		l.burst = 3000 // always room for a couple of full packets
	}
	l.tokens = l.burst
	l.last = l.clock()
	l.rate.Store(int64(r))
}

func (l *egressLimiter) clock() time.Time {
	if l.now != nil {
		return l.now()
	}
	return time.Now()
}

// Limit returns the configured limit in Mbit/s (0 = off).
func (l *egressLimiter) limit() float64 { return float64(l.rate.Load()) * 8 / 1e6 }

// allow charges n bytes. It returns false when the packet must be dropped. It
// may sleep up to egressMaxWait to pace the packet.
func (l *egressLimiter) allow(n int) bool {
	rate := l.rate.Load()
	if rate == 0 {
		return true
	}
	l.mu.Lock()
	r := float64(l.rate.Load())
	if r == 0 {
		l.mu.Unlock()
		return true
	}
	now := l.clock()
	l.tokens += now.Sub(l.last).Seconds() * r
	l.last = now
	if l.tokens > l.burst {
		l.tokens = l.burst
	}
	need := float64(n)
	if l.tokens >= need {
		l.tokens -= need
		l.mu.Unlock()
		return true
	}
	wait := time.Duration((need - l.tokens) / r * float64(time.Second))
	if wait > egressMaxWait && n > egressSmall {
		l.mu.Unlock()
		l.dropped.Add(1)
		return false
	}
	l.tokens -= need // goes negative: later packets see the debt
	l.mu.Unlock()
	l.limited.Add(1)
	if wait > 200*time.Microsecond {
		if l.sleep != nil {
			l.sleep(wait)
		} else {
			time.Sleep(wait)
		}
	}
	return true
}

// SetEgressLimit caps the rate of encrypted WireGuard packets leaving this
// bind (direct UDP, UDP relay and WebSocket relay), in Mbit/s of WireGuard
// packet bytes. 0 turns the limiter off.
func (b *HybridBind) SetEgressLimit(mbit float64) { b.eg.set(mbit) }

// EgressLimit returns the current limit in Mbit/s (0 = off).
func (b *HybridBind) EgressLimit() float64 { return b.eg.limit() }

// EgressStats returns packets dropped by the limiter and packets it delayed.
func (b *HybridBind) EgressStats() (dropped, limited int64) {
	return b.eg.dropped.Load(), b.eg.limited.Load()
}
