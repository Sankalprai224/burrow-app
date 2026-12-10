package main

import (
	"context"
	"errors"
	"testing"
	"time"
)

var t0 = time.Unix(10000, 0)

type step struct {
	at     int // seconds since t0
	a, b   bool
	want   string
	change bool
}

func runSteps(t *testing.T, name string, steps []step) {
	t.Helper()
	m := newLinkMachine([]string{"A", "B"})
	for i, s := range steps {
		want, ch := m.observe(t0.Add(time.Duration(s.at)*time.Second), map[string]bool{"A": s.a, "B": s.b})
		if want != s.want || ch != s.change {
			t.Fatalf("%s step %d (t=%ds): got (%q,%v) want (%q,%v)", name, i, s.at, want, ch, s.want, s.change)
		}
		if ch {
			m.commit(want)
		}
	}
}

func TestLinkMachinePriorityAtStart(t *testing.T) {
	runSteps(t, "both up", []step{
		{0, true, true, "A", true},
		{1, true, true, "A", false},
	})
	runSteps(t, "A down at start", []step{
		{0, false, true, "B", true},
		{1, false, true, "B", false},
	})
}

func TestLinkMachineDownNeedsThreeFailures(t *testing.T) {
	runSteps(t, "hysteresis", []step{
		{0, true, true, "A", true},
		{1, false, true, "A", false},
		{2, false, true, "A", false},
		{3, false, true, "B", true}, // third consecutive failure
	})
}

func TestLinkMachineFlappingDoesNotSwitch(t *testing.T) {
	steps := []step{{0, true, true, "A", true}}
	for i := 1; i <= 30; i++ {
		steps = append(steps, step{i, i%3 != 0, true, "A", false}) // one miss in three
	}
	runSteps(t, "flap", steps)
}

func TestLinkMachineFailbackAfterTenSeconds(t *testing.T) {
	steps := []step{
		{0, true, true, "A", true},
		{1, false, true, "A", false},
		{2, false, true, "A", false},
		{3, false, true, "B", true},
		{4, true, true, "B", false}, // A answers again: not trusted yet
		{8, true, true, "B", false},
		{13, true, true, "B", false}, // 9 s of success
		{14, true, true, "A", true},  // 10 s: back
	}
	runSteps(t, "failback", steps)
	// A single failure while recovering restarts the 10 s clock.
	runSteps(t, "recovery restarts", []step{
		{0, false, true, "B", true},
		{1, true, true, "B", false},
		{6, false, true, "B", false},
		{7, true, true, "B", false},
		{16, true, true, "B", false},
		{17, true, true, "A", true},
	})
}

func TestLinkMachineBothDownKeepsLast(t *testing.T) {
	runSteps(t, "both down", []step{
		{0, true, true, "A", true},
		{1, false, false, "A", false},
		{2, false, false, "A", false},
		{3, false, false, "A", false}, // both down: stay on A
		{4, false, false, "A", false},
		{5, false, true, "A", false}, // B answers but was down too: needs 10 s
	})
}

func TestLinkMachineBothDownThenOneRecovers(t *testing.T) {
	runSteps(t, "recover", []step{
		{0, true, true, "A", true},
		{1, false, false, "A", false},
		{2, false, false, "A", false},
		{3, false, false, "A", false},
		{4, false, true, "A", false}, // B needs 10 s of success first
		{13, false, true, "A", false},
		{14, false, true, "B", true},
	})
}

func TestLinkMachineNeverStartsUp(t *testing.T) {
	runSteps(t, "none", []step{
		{0, false, false, "", false},
		{1, false, false, "", false},
		{2, false, true, "", false}, // B answers, but only counts after 10 s
		{12, false, true, "B", true},
	})
}

func TestLinkMonitorActsAndRetries(t *testing.T) {
	pingOK := map[string]bool{"A": true, "B": true}
	var applied []string
	failApply := false
	lm := newLinkMonitor([]string{"A", "B"},
		func(_ context.Context, l string) (time.Duration, error) {
			if pingOK[l] {
				return 5 * time.Millisecond, nil
			}
			return 0, errors.New("timeout")
		},
		func(l string) error {
			if failApply {
				return errors.New("ip failed")
			}
			applied = append(applied, l)
			return nil
		})
	clock := t0
	lm.now = func() time.Time { return clock }
	tick := func() { clock = clock.Add(time.Second); lm.tick(context.Background()) }

	tick()
	if len(applied) != 1 || applied[0] != "A" {
		t.Fatalf("applied %v", applied)
	}
	pingOK["A"] = false
	failApply = true
	tick()
	tick()
	tick() // A is down now, but the route command fails: no commit
	if lm.m.active != "A" || lm.switches != 1 {
		t.Fatalf("committed despite failure: %s %d", lm.m.active, lm.switches)
	}
	failApply = false
	tick() // retried
	if lm.m.active != "B" || len(applied) != 2 || applied[1] != "B" {
		t.Fatalf("retry failed: %s %v", lm.m.active, applied)
	}
	st := lm.state()
	if st["active"] != "B" || st["switches"] != 2 {
		t.Fatalf("state %v", st)
	}
}
