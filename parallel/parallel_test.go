// Copyright 2026 Governate
// SPDX-License-Identifier: Apache-2.0

package parallel

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestDoRunsEveryItemInOrder(t *testing.T) {
	items := make([]int, 500)
	for i := range items {
		items[i] = i
	}
	out := make([]int, len(items))
	errs := Do(context.Background(), items, 8, func(_ context.Context, i, v int) error {
		out[i] = v * 2
		if v%100 == 7 {
			return errors.New("bad item")
		}
		return nil
	})
	for i, v := range out {
		if v != i*2 {
			t.Fatalf("item %d not processed", i)
		}
	}
	if Failed(errs) != 5 || errs[7] == nil || errs[8] != nil {
		t.Fatalf("errors not reported per item: %d failed", Failed(errs))
	}
}

// All `limit` workers must be inside fn at the same moment, and never more.
func TestDoRunsConcurrentlyUpToLimit(t *testing.T) {
	const limit = 4
	var running, peak atomic.Int32
	allIn := make(chan struct{})

	errs := Do(context.Background(), make([]struct{}, 40), limit, func(context.Context, int, struct{}) error {
		n := running.Add(1)
		defer running.Add(-1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		if n == limit {
			select {
			case <-allIn:
			default:
				close(allIn)
			}
		}
		select {
		case <-allIn:
			return nil
		case <-time.After(5 * time.Second):
			return errors.New("workers never ran at the same time")
		}
	})
	if Failed(errs) != 0 {
		t.Fatal(errs[0])
	}
	if peak.Load() != limit {
		t.Fatalf("peak concurrency %d, want %d", peak.Load(), limit)
	}
}

func TestDoStopsStartingAfterCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var started atomic.Int32
	errs := Do(ctx, make([]struct{}, 100), 1, func(context.Context, int, struct{}) error {
		if started.Add(1) == 3 {
			cancel()
		}
		return nil
	})
	if s := started.Load(); s > 4 {
		t.Fatalf("%d items started after cancel", s)
	}
	if !errors.Is(errs[99], context.Canceled) {
		t.Fatal("unstarted items did not report cancellation")
	}
}

func TestDoEmpty(t *testing.T) {
	if errs := Do(context.Background(), []int(nil), 0, func(context.Context, int, int) error { return nil }); len(errs) != 0 {
		t.Fatal("non-empty result for empty input")
	}
}
