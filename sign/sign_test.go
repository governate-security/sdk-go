// Copyright 2026 Governate
// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"bytes"
	"crypto/mldsa"
	"testing"
)

func TestSignVerify(t *testing.T) {
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("file header")
	sig, err := k.Sign("test/header", msg)
	if err != nil {
		t.Fatal(err)
	}
	if !Verify(k.Public(), "test/header", msg, sig) {
		t.Fatal("a valid signature did not verify")
	}

	other, _ := GenerateKey()
	tampered := bytes.Clone(sig)
	tampered[100] ^= 1
	cases := map[string]bool{
		"another purpose":   Verify(k.Public(), "test/licence", msg, sig),
		"another message":   Verify(k.Public(), "test/header", []byte("other"), sig),
		"another key":       Verify(other.Public(), "test/header", msg, sig),
		"altered signature": Verify(k.Public(), "test/header", msg, tampered),
		"short signature":   Verify(k.Public(), "test/header", msg, sig[:64]),
		"short key":         Verify(k.Public()[:32], "test/header", msg, sig),
		"no context":        Verify(k.Public(), "", msg, sig),
		"nothing":           Verify(nil, "test/header", nil, nil),
	}
	for name, accepted := range cases {
		if accepted {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := k.Sign("", msg); err == nil {
		t.Error("signed with no context")
	}
}

// The sizes are those of ML-DSA-87 and nothing smaller.
func TestParameterSet(t *testing.T) {
	k, _ := GenerateKey()
	sig, _ := k.Sign("test", []byte("m"))
	if len(k.Public()) != 2592 || len(sig) != 4627 || len(k.Seed()) != 32 {
		t.Fatalf("public %d, signature %d, seed %d bytes", len(k.Public()), len(sig), len(k.Seed()))
	}
	if PublicKeySize != mldsa.MLDSA87().PublicKeySize() || SignatureSize != mldsa.MLDSA87().SignatureSize() || Algorithm != mldsa.MLDSA87().String() {
		t.Fatalf("constants do not describe ML-DSA-87 (%s)", mldsa.MLDSA87())
	}
}

func TestSeedRoundTrip(t *testing.T) {
	k, _ := GenerateKey()
	again, err := NewPrivateKey(k.Seed())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(again.Public(), k.Public()) {
		t.Fatal("a key rebuilt from its seed has a different public key")
	}
	sig, _ := again.Sign("test", []byte("m"))
	if !Verify(k.Public(), "test", []byte("m"), sig) {
		t.Fatal("rebuilt key's signature does not verify")
	}
	if _, err := NewPrivateKey(make([]byte, 16)); err == nil {
		t.Error("accepted a 16-byte seed")
	}
}
