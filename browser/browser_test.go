// Copyright 2026 Governate
// SPDX-License-Identifier: Apache-2.0

package browser

import (
	"bytes"
	"testing"

	"github.com/governate-security/sdk-go/gvf"
	"github.com/governate-security/sdk-go/keywrap"
	"github.com/governate-security/sdk-go/sign"
)

// installation stands in for the server side of the exchange.
type installation struct {
	Installation
	unwrap *keywrap.PrivateKey
	signer *sign.PrivateKey
}

func newInstallation(t *testing.T) installation {
	t.Helper()
	unwrap, err := keywrap.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, _ := sign.GenerateKey()
	return installation{
		Installation: Installation{Origin: "https://docs.example.com", DeploymentID: "GV-TEST", KeyID: "k1",
			WrapKey: unwrap.Public().Bytes(), SigningKey: signer.Public()},
		unwrap: unwrap, signer: signer,
	}
}

func TestProtectOnTheDevice(t *testing.T) {
	inst := newInstallation(t)
	plain := bytes.Repeat([]byte("stays on the device "), 10_000)

	p, err := Prepare(inst.Installation)
	if err != nil {
		t.Fatal(err)
	}
	// What leaves the device: a header and a wrapped key. Neither holds the
	// file key or any of the content.
	h, err := gvf.HeaderFromSigningMessage(p.Message)
	if err != nil || h.FileID != p.FileID || h.Origin != inst.Origin || h.DeploymentID != "GV-TEST" {
		t.Fatalf("prepared header: %+v %v", h, err)
	}
	// The installation unwraps the key and signs the header.
	fileKey, err := keywrap.Unwrap(inst.unwrap, p.WrappedKey, keywrap.Context{FileID: p.FileID, Purpose: keywrap.ToDeployment})
	if err != nil {
		t.Fatalf("installation cannot unwrap the key: %v", err)
	}
	if bytes.Contains(p.WrappedKey, fileKey) || bytes.Contains(p.Message, fileKey) {
		t.Fatal("the file key left the device unwrapped")
	}
	sig, _ := inst.signer.Sign(gvf.SigContext, p.Message)

	out, err := Encrypt(p.Handle, sig, plain)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out, plain[:64]) {
		t.Fatal("output contains plaintext")
	}
	// The installation can open what the device made.
	file, err := gvf.Open(bytes.NewReader(out))
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Verify(inst.signer.Public()); err != nil {
		t.Fatal(err)
	}
	var back bytes.Buffer
	if err := file.Decrypt(&back, fileKey); err != nil || !bytes.Equal(back.Bytes(), plain) {
		t.Fatalf("installation cannot decrypt the device's file: %v", err)
	}

	// A handle works once.
	if _, err := Encrypt(p.Handle, sig, plain); err == nil {
		t.Fatal("a handle was used twice")
	}
}

func TestRefusals(t *testing.T) {
	inst := newInstallation(t)
	other := newInstallation(t)

	// A signature from anyone but the installation is refused, and the
	// prepared key is gone afterwards.
	p, _ := Prepare(inst.Installation)
	forged, _ := other.signer.Sign(gvf.SigContext, p.Message)
	if _, err := Encrypt(p.Handle, forged, []byte("x")); err == nil {
		t.Fatal("accepted a signature from another installation")
	}
	real, _ := inst.signer.Sign(gvf.SigContext, p.Message)
	if _, err := Encrypt(p.Handle, real, []byte("x")); err == nil {
		t.Fatal("a handle survived a failed attempt")
	}

	p, _ = Prepare(inst.Installation)
	Discard(p.Handle)
	sig, _ := inst.signer.Sign(gvf.SigContext, p.Message)
	if _, err := Encrypt(p.Handle, sig, []byte("x")); err == nil {
		t.Fatal("a discarded handle still worked")
	}
	if _, err := Encrypt(987654, sig, []byte("x")); err == nil {
		t.Fatal("an unknown handle worked")
	}

	bad := inst.Installation
	bad.WrapKey = []byte("short")
	if _, err := Prepare(bad); err == nil {
		t.Error("accepted a malformed wrapping key")
	}
	bad = inst.Installation
	bad.SigningKey = bad.SigningKey[:32]
	if _, err := Prepare(bad); err == nil {
		t.Error("accepted a malformed signing key")
	}
	bad = inst.Installation
	bad.Origin = "http://evil.example.com"
	if _, err := Prepare(bad); err == nil {
		t.Error("accepted a non-https address")
	}
}

// Two files prepared at once do not share a key.
func TestFilesDoNotShareKeys(t *testing.T) {
	inst := newInstallation(t)
	a, _ := Prepare(inst.Installation)
	b, _ := Prepare(inst.Installation)
	ka, _ := keywrap.Unwrap(inst.unwrap, a.WrappedKey, keywrap.Context{FileID: a.FileID, Purpose: keywrap.ToDeployment})
	kb, _ := keywrap.Unwrap(inst.unwrap, b.WrappedKey, keywrap.Context{FileID: b.FileID, Purpose: keywrap.ToDeployment})
	if a.FileID == b.FileID || a.Handle == b.Handle || bytes.Equal(ka, kb) {
		t.Fatal("two files share an ID, a handle or a key")
	}
}
