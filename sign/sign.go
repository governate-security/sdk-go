// Copyright 2026 Governate
// SPDX-License-Identifier: Apache-2.0

// Package sign makes and checks the product's own signatures: the header of
// every protected file, and licences.
//
// The algorithm is ML-DSA-87 (FIPS 204), the post-quantum signature the NSA's
// CNSA 2.0 suite requires at every classification level. It is fixed; there
// is no negotiation. Every signature is bound to a context string, so a
// signature made for one purpose is never valid for another.
package sign

import (
	"crypto/mldsa"
	"errors"
)

const (
	// Algorithm is the name written into files and licences.
	Algorithm = "ML-DSA-87"

	SeedSize      = mldsa.PrivateKeySize
	PublicKeySize = mldsa.MLDSA87PublicKeySize
	SignatureSize = mldsa.MLDSA87SignatureSize
)

// PrivateKey signs. It is created from, and stored as, a 32-byte seed.
type PrivateKey struct{ k *mldsa.PrivateKey }

// GenerateKey creates a new signing key.
func GenerateKey() (*PrivateKey, error) {
	k, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, err
	}
	return &PrivateKey{k}, nil
}

// NewPrivateKey rebuilds a signing key from its seed.
func NewPrivateKey(seed []byte) (*PrivateKey, error) {
	if len(seed) != SeedSize {
		return nil, errors.New("sign: seed must be 32 bytes")
	}
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	if err != nil {
		return nil, err
	}
	return &PrivateKey{k}, nil
}

// Seed returns the secret the key is stored as.
func (p *PrivateKey) Seed() []byte { return p.k.Bytes() }

// Public returns the matching public key.
func (p *PrivateKey) Public() []byte { return p.k.PublicKey().Bytes() }

// Sign signs message for the purpose named by context.
func (p *PrivateKey) Sign(context string, message []byte) ([]byte, error) {
	if context == "" {
		return nil, errors.New("sign: a context is required")
	}
	return p.k.Sign(nil, message, &mldsa.Options{Context: context})
}

// Verify reports whether signature is public's signature of message for the
// purpose named by context. A malformed key or signature is simply invalid.
func Verify(public []byte, context string, message, signature []byte) bool {
	if context == "" || len(public) != PublicKeySize || len(signature) != SignatureSize {
		return false
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), public)
	if err != nil {
		return false
	}
	return mldsa.Verify(pk, message, signature, &mldsa.Options{Context: context}) == nil
}
