package main

import (
	"context"
	"errors"
	"testing"

	"burrow/internal/bwest"
)

func TestCapacityToLimit(t *testing.T) {
	cases := []struct{ cap, prior, want float64 }{
		{20, 0, 17},
		{100, 0, 85},
		{40, 0, 34},
		{1, 0, 2},      // floor
		{0.5, 0, 2},    // floor
		{500, 0, 100},  // ceiling
		{5, 40, 20},    // would be 4.25; not below half the prior (20)
		{30, 40, 25.5}, // above the half-prior floor: plain rule
		{2, 3, 2},      // half prior is 1.5, below the 2 floor
		{200, 90, 100}, // ceiling still applies
		{20, 10, 17},   // raising is not limited
	}
	for _, c := range cases {
		if got := capacityToLimit(c.cap, c.prior); got < c.want-1e-9 || got > c.want+1e-9 {
			t.Errorf("capacityToLimit(%v,%v)=%v want %v", c.cap, c.prior, got, c.want)
		}
	}
}

func newTestShaper(res bwest.Result, err error, manual float64) (*shaper, *float64) {
	var applied float64
	s := &shaper{
		set:       func(v float64) { applied = v },
		probe:     func(context.Context) (bwest.Result, error) { return res, err },
		manualMax: manual,
	}
	return s, &applied
}

func TestShaperRunOnce(t *testing.T) {
	s, applied := newTestShaper(bwest.Result{CapacityMbit: 20}, nil, 0)
	s.runOnce(context.Background())
	if *applied != 17 || s.current != 17 {
		t.Fatalf("applied %v", *applied)
	}
	// A terrible later measurement may only halve the limit.
	s.probe = func(context.Context) (bwest.Result, error) { return bwest.Result{CapacityMbit: 2}, nil }
	s.runOnce(context.Background())
	if *applied != 8.5 {
		t.Fatalf("after bad probe limit %v, want 8.5", *applied)
	}
}

func TestShaperUnreachableKeepsLimit(t *testing.T) {
	s, applied := newTestShaper(bwest.Result{}, errors.New("no answer"), 0)
	s.current = 12
	s.runOnce(context.Background())
	if *applied != 0 || s.current != 12 || s.lastErr == "" {
		t.Fatalf("unreachable probe changed the limit: %v %v", *applied, s.current)
	}
}

func TestShaperManualCeiling(t *testing.T) {
	s, applied := newTestShaper(bwest.Result{CapacityMbit: 80}, nil, 30)
	s.runOnce(context.Background())
	if *applied != 30 {
		t.Fatalf("manual ceiling ignored: %v", *applied)
	}
}
