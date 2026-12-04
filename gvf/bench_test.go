// Copyright 2026 Governate
// SPDX-License-Identifier: Apache-2.0

package gvf

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"testing"

	"github.com/governate-security/sdk-go/parallel"
)

// Encrypting a batch of 1 MiB files one at a time and on all CPUs.
func benchmarkBatch(b *testing.B, limit int) {
	f := newFixture(b)
	plain := make([]byte, 1<<20)
	rand.Read(plain)
	files := make([]struct{}, 64)
	b.SetBytes(int64(len(plain) * len(files)))
	for b.Loop() {
		errs := parallel.Do(context.Background(), files, limit, func(context.Context, int, struct{}) error {
			h := f.header()
			h.ChunkSize = DefaultChunkSize
			return Encrypt(io.Discard, bytes.NewReader(plain), h, f.fileKey, f.sign)
		})
		if parallel.Failed(errs) != 0 {
			b.Fatal(errs)
		}
	}
}

func BenchmarkEncryptBatchSequential(b *testing.B) { benchmarkBatch(b, 1) }
func BenchmarkEncryptBatchParallel(b *testing.B)   { benchmarkBatch(b, 0) }
