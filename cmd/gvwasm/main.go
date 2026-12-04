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
//
// Keys and messages cross as base64 strings; file content as a Uint8Array.
// All the logic is in package browser, which is tested natively.
package main

import (
	"encoding/base64"
	"syscall/js"

	"github.com/governate-security/sdk-go/browser"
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

func main() {
	js.Global().Set("governate", map[string]any{
		"prepare": js.FuncOf(prepare),
		"encrypt": js.FuncOf(encrypt),
	})
	select {} // keep serving the page
}
