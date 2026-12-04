// Copyright 2026 Governate
// SPDX-License-Identifier: Apache-2.0

package keywrap

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func newFileKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, FileKeySize)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func TestWrapUnwrap(t *testing.T) {
	priv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	fileKey := newFileKey(t)
	ctx := Context{FileID: "file-1", Purpose: ToDeployment}

	wrapped, err := Wrap(priv.Public(), fileKey, ctx)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(wrapped, fileKey) {
		t.Fatal("wrapped output contains the file key in the clear")
	}
	got, err := Unwrap(priv, wrapped, ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, fileKey) {
		t.Fatal("unwrapped key differs")
	}
}

func TestUnwrapRejects(t *testing.T) {
	priv, _ := GenerateKey()
	other, _ := GenerateKey()
	fileKey := newFileKey(t)
	ctx := Context{FileID: "file-1", Purpose: ToDeployment}
	wrapped, err := Wrap(priv.Public(), fileKey, ctx)
	if err != nil {
		t.Fatal(err)
	}

	tampered := bytes.Clone(wrapped)
	tampered[len(tampered)-1] ^= 1

	cases := []struct {
		name    string
		priv    *PrivateKey
		wrapped []byte
		ctx     Context
	}{
		{"wrong key", other, wrapped, ctx},
		{"wrong file", priv, wrapped, Context{FileID: "file-2", Purpose: ToDeployment}},
		{"wrong direction", priv, wrapped, Context{FileID: "file-1", Purpose: ToRecipient}},
		{"tampered", priv, tampered, ctx},
		{"truncated", priv, wrapped[:len(wrapped)-1], ctx},
		{"empty", priv, nil, ctx},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := Unwrap(c.priv, c.wrapped, c.ctx); err == nil {
				t.Fatal("unwrap succeeded, want failure")
			}
		})
	}
}

func TestWrapRejectsBadInput(t *testing.T) {
	priv, _ := GenerateKey()
	good := Context{FileID: "f", Purpose: ToRecipient}
	if _, err := Wrap(priv.Public(), make([]byte, 16), good); err == nil {
		t.Error("accepted a 16-byte file key")
	}
	if _, err := Wrap(priv.Public(), make([]byte, FileKeySize), Context{Purpose: ToRecipient}); err == nil {
		t.Error("accepted an empty file ID")
	}
	if _, err := Wrap(priv.Public(), make([]byte, FileKeySize), Context{FileID: "f", Purpose: "other"}); err == nil {
		t.Error("accepted an unknown purpose")
	}
}

func TestContextEncodingIsUnambiguous(t *testing.T) {
	a, _ := Context{FileID: "ab", Purpose: ToRecipient}.info()
	b, _ := Context{FileID: "a", Purpose: ToRecipient}.info()
	if bytes.Equal(a, b) {
		t.Fatal("different contexts encode to the same bytes")
	}
}

func TestKeySerialization(t *testing.T) {
	priv, _ := GenerateKey()
	privBytes, err := priv.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	priv2, err := ParsePrivateKey(privBytes)
	if err != nil {
		t.Fatal(err)
	}
	pub2, err := ParsePublicKey(priv.Public().Bytes())
	if err != nil {
		t.Fatal(err)
	}

	fileKey := newFileKey(t)
	ctx := Context{FileID: "f", Purpose: ToRecipient}
	wrapped, err := Wrap(pub2, fileKey, ctx)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Unwrap(priv2, wrapped, ctx)
	if err != nil || !bytes.Equal(got, fileKey) {
		t.Fatalf("round trip through serialized keys failed: %v", err)
	}
	if _, err := ParsePublicKey([]byte("short")); err == nil {
		t.Error("parsed a malformed public key")
	}
}

// The suite is ML-KEM-1024, not a smaller or mixed one: the sizes say so.
func TestParameterSet(t *testing.T) {
	if kem().ID() != 0x0042 {
		t.Fatalf("KEM ID %#04x is not ML-KEM-1024 (0x0042)", kem().ID())
	}
	priv, _ := GenerateKey()
	if n := len(priv.Public().Bytes()); n != 1568 {
		t.Fatalf("public key is %d bytes; ML-KEM-1024 keys are 1568", n)
	}
	wrapped, err := Wrap(priv.Public(), make([]byte, FileKeySize), Context{FileID: "f", Purpose: ToRecipient})
	if err != nil {
		t.Fatal(err)
	}
	// ML-KEM-1024 ciphertext, then the 32-byte key and the 16-byte tag.
	if len(wrapped) != 1568+32+16 {
		t.Fatalf("wrapped key is %d bytes, want %d", len(wrapped), 1568+32+16)
	}
	if Suite != "HPKE/ML-KEM-1024/HKDF-SHA384/AES-256-GCM" {
		t.Fatalf("suite name %q", Suite)
	}
}
