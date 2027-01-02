package main

import (
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestEachRunsAFewAtATime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var now, most, ran atomic.Int64
		began := time.Now()
		err := each(10, 2, func(int) error {
			if n := now.Add(1); n > most.Load() {
				most.Store(n)
			}
			time.Sleep(time.Second)
			now.Add(-1)
			ran.Add(1)
			return nil
		})
		if err != nil || ran.Load() != 10 || most.Load() != 2 || time.Since(began) != 5*time.Second {
			t.Errorf("err %v, ran %d, at most %d at once, in %s", err, ran.Load(), most.Load(), time.Since(began))
		}
	})
}

func TestEachStopsAtAnError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		full := errors.New("disk full")
		var ran, ended atomic.Int64
		err := each(10, 2, func(i int) error {
			ran.Add(1)
			defer ended.Add(1)
			if i == 2 {
				return full
			}
			time.Sleep(time.Second)
			return nil
		})
		if !errors.Is(err, full) || ran.Load() > 4 || ran.Load() != ended.Load() {
			t.Errorf("err %v, ran %d, ended %d", err, ran.Load(), ended.Load())
		}
	})
}
