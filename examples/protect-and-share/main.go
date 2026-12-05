// Copyright 2026 Governate
// SPDX-License-Identifier: Apache-2.0

// Command protect-and-share protects a file with a policy, keeps it on the
// installation so the reader can open it in a browser, shares it with one
// person, and lets them print it, three opens in all.
//
//	export GOVERNATE_ADDRESS=https://docs.example.com
//	export GOVERNATE_KEY=gvk_...   # a key with Protect, and Share and set permissions
//	go run ./examples/protect-and-share report.pdf dana@example.com
//
// The file is encrypted on this machine; the installation receives only its
// wrapped key, and then the protected file.
package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/governate-security/sdk-go/client"
)

func main() {
	if len(os.Args) != 3 || os.Getenv("GOVERNATE_ADDRESS") == "" || os.Getenv("GOVERNATE_KEY") == "" {
		fmt.Fprintln(os.Stderr, "usage: GOVERNATE_ADDRESS=... GOVERNATE_KEY=... protect-and-share <file> <email>")
		os.Exit(2)
	}
	if err := run(context.Background(), os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, "protect-and-share:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, path, email string) error {
	gv, err := client.New(os.Getenv("GOVERNATE_ADDRESS"), os.Getenv("GOVERNATE_KEY"))
	if err != nil {
		return err
	}
	in, err := os.Open(path)
	if err != nil {
		return err
	}
	defer in.Close()

	// Encrypt here, with the organisation's Confidential policy.
	var protected bytes.Buffer
	id, err := gv.ProtectWithPolicy(ctx, &protected, in, "Confidential")
	if err != nil {
		return err
	}
	if err := os.WriteFile(path+".gvf", protected.Bytes(), 0o644); err != nil {
		return err
	}
	// Keep it on the installation too, so the reader opens it in a browser.
	if err := gv.Upload(ctx, id, filepath.Base(path), bytes.NewReader(protected.Bytes())); err != nil {
		return err
	}

	if err := gv.Share(ctx, id, email); err != nil {
		return err
	}
	// Start from the file's own permissions and change only what is needed.
	p, _, err := gv.Policy(ctx, id)
	if err != nil {
		return err
	}
	p.Print, p.AccessCount = true, 3
	if err := gv.SetPolicy(ctx, id, p); err != nil {
		return err
	}
	fmt.Printf("protected %s as %s, wrote %s.gvf\n", path, id, path)
	fmt.Printf("shared with %s: they may print it, %d opens in all\n", email, p.AccessCount)
	fmt.Printf("they open it at %s/open/%s\n", gv.Address(), id)
	return nil
}
