// Copyright 2026 Governate
// SPDX-License-Identifier: Apache-2.0

package browser

import (
	"bytes"
	"testing"

	"github.com/governate-security/sdk-go/device"
	"github.com/governate-security/sdk-go/gvf"
	"github.com/governate-security/sdk-go/keywrap"
)

// A browser reads a file whose key the installation released to its device:
// the installation's signature is checked, and only the content comes out.
func TestReadOnTheDevice(t *testing.T) {
	inst := newInstallation(t)
	plain := []byte("decrypted in the browser, never on the server")
	p, _ := Prepare(inst.Installation)
	fileKey, _ := keywrap.Unwrap(inst.unwrap, p.WrappedKey, keywrap.Context{FileID: p.FileID, Purpose: keywrap.ToDeployment})
	sig, _ := inst.signer.Sign(gvf.SigContext, p.Message)
	protected, err := Encrypt(p.Handle, sig, plain)
	if err != nil {
		t.Fatal(err)
	}

	browser, _ := device.New("Chrome on macOS", "browser")
	pub, _ := keywrap.ParsePublicKey(browser.KEMPublic())
	wrapped, _ := keywrap.Wrap(pub, fileKey, keywrap.Context{FileID: p.FileID, Purpose: keywrap.ToRecipient})

	got, err := Read(browser, p.FileID, wrapped, inst.SigningKey, protected)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("reading: %q %v", got, err)
	}
	other := newInstallation(t)
	if _, err := Read(browser, p.FileID, wrapped, other.SigningKey, protected); err == nil {
		t.Fatal("a file signed by another installation was read")
	}
	if _, err := Read(browser, "someotherfile", wrapped, inst.SigningKey, protected); err == nil {
		t.Fatal("a key released for one file opened another")
	}
	stranger, _ := device.New("Someone else", "browser")
	if _, err := Read(stranger, p.FileID, wrapped, inst.SigningKey, protected); err == nil {
		t.Fatal("another device opened the key")
	}
}
