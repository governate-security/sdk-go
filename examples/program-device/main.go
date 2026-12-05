// Copyright 2026 Governate
// SPDX-License-Identifier: Apache-2.0

// Command program-device makes a program one of the installation's devices,
// keeps the device between runs, and opens a protected file with it.
//
//	export GOVERNATE_ADDRESS=https://docs.example.com
//	export GOVERNATE_KEY=gvk_...   # a key with Open
//	go run ./examples/program-device report.pdf.gvf
//
// The first run makes the device's two key pairs (ML-KEM-1024 and
// ML-DSA-87), registers their public halves and saves the device to
// device.json, readable only by this user. Later runs use the saved device.
// File keys then come wrapped to the device's own key, and every request the
// program makes is signed by it, so the API key alone, copied elsewhere,
// opens nothing. On an installation that releases files only to approved
// devices, the program's first device is approved as it registers; a later
// one waits for an administrator, under Devices.
package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"github.com/governate-security/sdk-go/client"
	"github.com/governate-security/sdk-go/device"
)

const saved = "device.json"

func main() {
	if len(os.Args) != 2 || os.Getenv("GOVERNATE_ADDRESS") == "" || os.Getenv("GOVERNATE_KEY") == "" {
		fmt.Fprintln(os.Stderr, "usage: GOVERNATE_ADDRESS=... GOVERNATE_KEY=... program-device <file.gvf>")
		os.Exit(2)
	}
	if err := run(context.Background(), os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, "program-device:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, path string) error {
	gv, err := client.New(os.Getenv("GOVERNATE_ADDRESS"), os.Getenv("GOVERNATE_KEY"))
	if err != nil {
		return err
	}
	d, err := loadOrMake(ctx, gv)
	if err != nil {
		return err
	}
	fmt.Printf("this program is device %s (key %s)\n", d.ID, device.Fingerprint(d.SignPublic()))

	in, err := os.Open(path)
	if err != nil {
		return err
	}
	defer in.Close()
	outPath := strings.TrimSuffix(path, ".gvf")
	out, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := gv.Open(ctx, out, in); err != nil {
		out.Close()
		os.Remove(outPath)
		return err
	}
	fmt.Printf("opened %s\n", outPath)
	return out.Close()
}

// loadOrMake uses the device saved by an earlier run, or makes and
// registers a new one. Registering again with the same keys is told the same
// device, and ties this run's sign-in to it.
func loadOrMake(ctx context.Context, gv *client.Client) (*device.Device, error) {
	raw, err := os.ReadFile(saved)
	switch {
	case err == nil:
		d, err := device.Unmarshal(raw)
		if err != nil {
			return nil, err
		}
		return d, gv.RegisterDevice(ctx, d)
	case !errors.Is(err, fs.ErrNotExist):
		return nil, err
	}
	host, _ := os.Hostname()
	d, err := device.New("Report builder on "+host, "sdk")
	if err != nil {
		return nil, err
	}
	if err := gv.RegisterDevice(ctx, d); err != nil {
		return nil, err
	}
	keep, err := d.Marshal()
	if err != nil {
		return nil, err
	}
	return d, os.WriteFile(saved, keep, 0o600)
}
