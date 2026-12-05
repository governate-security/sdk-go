// Copyright 2026 Governate
// SPDX-License-Identifier: Apache-2.0

//go:build js && wasm

// Command gvwasm is the browser build of the SDK. It puts two functions on
// the page, under window.governate, and stays running to serve them:
//
//	prepare({origin, deployment_id, key_id, wrap_key, signing_key})
//	    -> {handle, file_id, message, wrapped_key} or {error}
//	encrypt(handle, signature, bytes)
//	    -> {data: Uint8Array} or {error}
//	deviceNew(name)
//	    -> {secret, kem_public, sign_public} or {error}
//	deviceSign(secret, challenge)
//	    -> {signature} or {error}
//	deviceBind(secret, challenge)
//	    -> {signature} or {error}
//	deviceApprove(secret, device_id, sign_public)
//	    -> {signature} or {error}
//	deviceRead(secret, file_id, wrapped_key, signing_key, bytes)
//	    -> {data: Uint8Array} or {error}
//
// A browser is a device too: deviceNew makes its two key pairs, and the page
// keeps the secret (both private keys) in the browser's own storage.
// Keys and messages cross as base64 strings; file content as a Uint8Array.
// All the logic is in package browser, which is tested natively.
package main

import (
	"encoding/base64"
	"syscall/js"

	"github.com/governate-security/sdk-go/browser"
	"github.com/governate-security/sdk-go/device"
)

var b64 = base64.StdEncoding

func fail(msg string) any { return map[string]any{"error": msg} }

func prepare(_ js.Value, args []js.Value) any {
	if len(args) != 1 || args[0].Type() != js.TypeObject {
		return fail("prepare needs the installation's details")
	}
	in := args[0]
	text := func(name string) string {
		if v := in.Get(name); v.Type() == js.TypeString {
			return v.String()
		}
		return ""
	}
	wrapKey, err1 := b64.DecodeString(text("wrap_key"))
	signingKey, err2 := b64.DecodeString(text("signing_key"))
	if err1 != nil || err2 != nil {
		return fail("the installation's keys are malformed")
	}
	p, err := browser.Prepare(browser.Installation{
		Origin: text("origin"), DeploymentID: text("deployment_id"), KeyID: text("key_id"),
		WrapKey: wrapKey, SigningKey: signingKey,
	})
	if err != nil {
		return fail(err.Error())
	}
	return map[string]any{
		"handle":      p.Handle,
		"file_id":     p.FileID,
		"message":     b64.EncodeToString(p.Message),
		"wrapped_key": b64.EncodeToString(p.WrappedKey),
	}
}

func encrypt(_ js.Value, args []js.Value) any {
	if len(args) != 3 || args[0].Type() != js.TypeNumber || args[1].Type() != js.TypeString || args[2].Type() != js.TypeObject {
		return fail("encrypt needs a handle, a signature and the file's bytes")
	}
	sig, err := b64.DecodeString(args[1].String())
	if err != nil {
		browser.Discard(args[0].Int())
		return fail("the signature is malformed")
	}
	plain := make([]byte, args[2].Get("length").Int())
	js.CopyBytesToGo(plain, args[2])
	out, err := browser.Encrypt(args[0].Int(), sig, plain)
	if err != nil {
		return fail(err.Error())
	}
	data := js.Global().Get("Uint8Array").New(len(out))
	js.CopyBytesToJS(data, out)
	return map[string]any{"data": data}
}

func strings(args []js.Value, n int) ([]string, bool) {
	if len(args) != n {
		return nil, false
	}
	out := make([]string, n)
	for i, a := range args {
		if a.Type() != js.TypeString {
			return nil, false
		}
		out[i] = a.String()
	}
	return out, true
}

func openDevice(secret string) (*device.Device, error) {
	raw, err := b64.DecodeString(secret)
	if err != nil {
		return nil, err
	}
	return device.Unmarshal(raw)
}

func deviceNew(_ js.Value, args []js.Value) any {
	in, ok := strings(args, 1)
	if !ok {
		return fail("deviceNew needs a name")
	}
	d, err := device.New(in[0], "browser")
	if err != nil {
		return fail(err.Error())
	}
	raw, err := d.Marshal()
	if err != nil {
		return fail(err.Error())
	}
	return map[string]any{
		"secret":      b64.EncodeToString(raw),
		"kem_public":  b64.EncodeToString(d.KEMPublic()),
		"sign_public": b64.EncodeToString(d.SignPublic()),
	}
}

func deviceSign(_ js.Value, args []js.Value) any {
	in, ok := strings(args, 2)
	if !ok {
		return fail("deviceSign needs the device and a challenge")
	}
	d, err := openDevice(in[0])
	if err != nil {
		return fail("the device's keys are damaged")
	}
	sig, err := d.SignRegistration(in[1])
	if err != nil {
		return fail(err.Error())
	}
	return map[string]any{"signature": b64.EncodeToString(sig)}
}

func deviceBind(_ js.Value, args []js.Value) any {
	in, ok := strings(args, 2)
	if !ok {
		return fail("deviceBind needs the device and a challenge")
	}
	d, err := openDevice(in[0])
	if err != nil {
		return fail("the device's keys are damaged")
	}
	sig, err := d.SignBind(in[1])
	if err != nil {
		return fail(err.Error())
	}
	return map[string]any{"signature": b64.EncodeToString(sig)}
}

func deviceApprove(_ js.Value, args []js.Value) any {
	in, ok := strings(args, 3)
	if !ok {
		return fail("deviceApprove needs the device, the ID of the one to approve and its signing key")
	}
	d, err := openDevice(in[0])
	if err != nil {
		return fail("the device's keys are damaged")
	}
	target, err := b64.DecodeString(in[2])
	if err != nil {
		return fail("the signing key is malformed")
	}
	sig, err := d.SignApproval(in[1], target)
	if err != nil {
		return fail(err.Error())
	}
	return map[string]any{"signature": b64.EncodeToString(sig)}
}

func deviceRead(_ js.Value, args []js.Value) any {
	if len(args) != 5 || args[4].Type() != js.TypeObject {
		return fail("deviceRead needs the device, a file ID, the wrapped key, the installation's signing key and the file's bytes")
	}
	in, ok := strings(args[:4], 4)
	if !ok {
		return fail("deviceRead needs the device, a file ID, the wrapped key, the installation's signing key and the file's bytes")
	}
	d, err := openDevice(in[0])
	if err != nil {
		return fail("the device's keys are damaged")
	}
	wrapped, err1 := b64.DecodeString(in[2])
	signing, err2 := b64.DecodeString(in[3])
	if err1 != nil || err2 != nil {
		return fail("the keys are malformed")
	}
	protected := make([]byte, args[4].Get("length").Int())
	js.CopyBytesToGo(protected, args[4])
	plain, err := browser.Read(d, in[1], wrapped, signing, protected)
	if err != nil {
		return fail(err.Error())
	}
	data := js.Global().Get("Uint8Array").New(len(plain))
	js.CopyBytesToJS(data, plain)
	return map[string]any{"data": data}
}

func main() {
	js.Global().Set("governate", map[string]any{
		"prepare": js.FuncOf(prepare),
		"encrypt": js.FuncOf(encrypt),

		"deviceNew":     js.FuncOf(deviceNew),
		"deviceSign":    js.FuncOf(deviceSign),
		"deviceBind":    js.FuncOf(deviceBind),
		"deviceApprove": js.FuncOf(deviceApprove),
		"deviceRead":    js.FuncOf(deviceRead),
	})
	select {} // keep serving the page
}
