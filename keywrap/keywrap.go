// Copyright 2026 Governate
// SPDX-License-Identifier: Apache-2.0

// Package keywrap wraps a file key for one recipient so that it can leave a
// machine. It is used in both directions: a client wraps a new file key to the
// deployment, and the deployment wraps a released file key to a recipient.
//
// Wrapping is standard HPKE (RFC 9180) using only the Go standard library.
// The suite is the one the NSA's CNSA 2.0 calls for: ML-KEM-1024 (FIPS 203)
// for key establishment, HKDF with SHA-384, and AES-256-GCM. It is fixed;
// there is no negotiation.
package keywrap

import (
	"crypto/hpke"
	"encoding/binary"
	"errors"
	"fmt"
)

// Suite names the fixed HPKE ciphersuite.
const Suite = "HPKE/ML-KEM-1024/HKDF-SHA384/AES-256-GCM"

// FileKeySize is the only file key length accepted.
const FileKeySize = 32

// Purpose says which way a wrapped key is travelling. It is bound into the
// wrap, so a key wrapped for one direction cannot be replayed in the other.
type Purpose string

const (
	// ToDeployment: a client sends a new file key to the deployment.
	ToDeployment Purpose = "to-deployment"
	// ToRecipient: the deployment releases a file key to a recipient.
	ToRecipient Purpose = "to-recipient"
)

// Context is bound into every wrap. Unwrapping with a different Context fails.
type Context struct {
	FileID  string
	Purpose Purpose
}

func (c Context) info() ([]byte, error) {
	if c.FileID == "" {
		return nil, errors.New("keywrap: context has no file ID")
	}
	if c.Purpose != ToDeployment && c.Purpose != ToRecipient {
		return nil, fmt.Errorf("keywrap: unknown purpose %q", c.Purpose)
	}
	// Length-prefixed fields, so no two contexts encode to the same bytes.
	b := []byte("governate/v3/keywrap")
	for _, f := range []string{string(c.Purpose), c.FileID} {
		b = binary.BigEndian.AppendUint16(b, uint16(len(f)))
		b = append(b, f...)
	}
	return b, nil
}

func kem() hpke.KEM { return hpke.MLKEM1024() }

func kdf() hpke.KDF { return hpke.HKDFSHA384() }

// PrivateKey unwraps file keys. It never leaves the machine that generated it.
type PrivateKey struct{ k hpke.PrivateKey }

// PublicKey wraps file keys for the holder of the matching PrivateKey.
type PublicKey struct{ k hpke.PublicKey }

// GenerateKey creates a new key pair.
func GenerateKey() (*PrivateKey, error) {
	k, err := kem().GenerateKey()
	if err != nil {
		return nil, fmt.Errorf("keywrap: generate key: %w", err)
	}
	return &PrivateKey{k}, nil
}

// ParsePrivateKey reads a key written by PrivateKey.Bytes.
func ParsePrivateKey(b []byte) (*PrivateKey, error) {
	k, err := kem().NewPrivateKey(b)
	if err != nil {
		return nil, fmt.Errorf("keywrap: parse private key: %w", err)
	}
	return &PrivateKey{k}, nil
}

// ParsePublicKey reads a key written by PublicKey.Bytes.
func ParsePublicKey(b []byte) (*PublicKey, error) {
	k, err := kem().NewPublicKey(b)
	if err != nil {
		return nil, fmt.Errorf("keywrap: parse public key: %w", err)
	}
	return &PublicKey{k}, nil
}

// Bytes serializes the private key. Treat the result as a secret.
func (p *PrivateKey) Bytes() ([]byte, error) { return p.k.Bytes() }

// Public returns the matching public key.
func (p *PrivateKey) Public() *PublicKey { return &PublicKey{p.k.PublicKey()} }

// Bytes serializes the public key.
func (p *PublicKey) Bytes() []byte { return p.k.Bytes() }

// Wrap encrypts fileKey to pub. The result is safe to send or store.
func Wrap(pub *PublicKey, fileKey []byte, ctx Context) ([]byte, error) {
	if len(fileKey) != FileKeySize {
		return nil, fmt.Errorf("keywrap: file key must be %d bytes, got %d", FileKeySize, len(fileKey))
	}
	info, err := ctx.info()
	if err != nil {
		return nil, err
	}
	wrapped, err := hpke.Seal(pub.k, kdf(), hpke.AES256GCM(), info, fileKey)
	if err != nil {
		return nil, fmt.Errorf("keywrap: wrap: %w", err)
	}
	return wrapped, nil
}

// Unwrap recovers a file key wrapped to priv under the same Context.
func Unwrap(priv *PrivateKey, wrapped []byte, ctx Context) ([]byte, error) {
	info, err := ctx.info()
	if err != nil {
		return nil, err
	}
	fileKey, err := hpke.Open(priv.k, kdf(), hpke.AES256GCM(), info, wrapped)
	if err != nil {
		return nil, errors.New("keywrap: unwrap failed: wrong key, wrong context or damaged data")
	}
	if len(fileKey) != FileKeySize {
		return nil, errors.New("keywrap: unwrapped key has the wrong length")
	}
	return fileKey, nil
}
