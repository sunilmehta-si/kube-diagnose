package main

import "testing"

func TestIdleShare(t *testing.T) {
	before := parseProcessorTimes("cpu  100 0 100 700 100 0 0 0 0 0\ncpu0 1 1 1 1 1 1 1 1 1 1\n")
	after := parseProcessorTimes("cpu  150 0 120 720 110 0 0 0 50 0\n")
	// 100 more in all, 20 of them idle; the 10 spent waiting for a disk are not, and guest time is in user already.
	if got, ok := idleShare(before, after); !ok || got != 0.20 {
		t.Errorf("idle %v, %v; want 0.20", got, ok)
	}
	for _, s := range []string{"", "cpu 1 2", "intr 1 2 3 4 5 6 7 8 9", "cpu a b c d e f g h"} {
		if got := parseProcessorTimes(s); got != [2]float64{} {
			t.Errorf("%q: %v", s, got)
		}
	}
	if _, ok := idleShare([2]float64{}, after); ok {
		t.Error("without a first reading the share is not known")
	}
	if _, ok := idleShare(after, after); ok {
		t.Error("with no time between two readings the share is not known")
	}
}
