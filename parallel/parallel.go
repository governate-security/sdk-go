// Copyright 2026 Governate
// SPDX-License-Identifier: Apache-2.0

// Package parallel runs independent pieces of work, such as encrypting or
// uploading many files, on several goroutines at once with a fixed limit.
package parallel

import (
	"context"
	"runtime"
	"sync"
)

// Do calls fn once for every item, running up to limit calls at the same
// time, and returns one error per item in the same order as items. A limit of
// zero or less means one worker per CPU.
//
// One item failing does not stop the others: a batch of files should not be
// abandoned because one of them is unreadable. Cancelling ctx stops new items
// from starting; those not started report ctx's error.
func Do[T any](ctx context.Context, items []T, limit int, fn func(ctx context.Context, index int, item T) error) []error {
	errs := make([]error, len(items))
	if len(items) == 0 {
		return errs
	}
	if limit <= 0 {
		limit = runtime.GOMAXPROCS(0)
	}
	limit = min(limit, len(items))

	next := make(chan int)
	var wg sync.WaitGroup
	for range limit {
		wg.Go(func() {
			for i := range next {
				errs[i] = fn(ctx, i, items[i])
			}
		})
	}
	for i := range items {
		select {
		case next <- i:
		case <-ctx.Done():
			for j := i; j < len(items); j++ {
				errs[j] = ctx.Err()
			}
			close(next)
			wg.Wait()
			return errs
		}
	}
	close(next)
	wg.Wait()
	return errs
}

// Failed counts the non-nil errors returned by Do.
func Failed(errs []error) int {
	n := 0
	for _, err := range errs {
		if err != nil {
			n++
		}
	}
	return n
}
