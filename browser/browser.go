// Copyright 2026 Governate
// SPDX-License-Identifier: Apache-2.0

// Package browser is the part of the product that runs inside a web page,
// compiled to WebAssembly: it encrypts a file on the user's own device so
// that the installation only ever receives ciphertext.
//
// Protecting a file takes two steps, because the installation signs the
// file's header in between:
//
//	Prepare  makes a file key, wraps it to the installation, and returns the
//	         header for the installation to sign;
//	Encrypt  checks the signature that came back and produces the .gvf.
//
// The file key never leaves this package unwrapped.
package browser

import (
	"bytes"
	"crypto/rand"
	"errors"
	"sync"

	"github.com/governate-security/sdk-go/gvf"
	"github.com/governate-security/sdk-go/keywrap"
	"github.com/governate-security/sdk-go/sign"
)

// Installation is what a page learns from the installation's public
// description before it can protect a file.
type Installation struct {
	Origin       string
	DeploymentID string
	KeyID        string
	WrapKey      []byte // ML-KEM-1024 public key
	SigningKey   []byte // ML-DSA-87 public key
}

// Prepared is what the page sends to the installation to register a file.
type Prepared struct {
	Handle     int
	FileID     string
	Message    []byte // the header to be signed
	WrappedKey []byte // the file key, wrapped to the installation
}

type pending struct {
	fileKey    []byte
	message    []byte
	signingKey []byte
}

var (
	mu      sync.Mutex
	next    int
	waiting = map[int]pending{}
)

// Prepare starts protecting one file.
func Prepare(in Installation) (*Prepared, error) {
	if len(in.SigningKey) != sign.PublicKeySize {
		return nil, errors.New("the installation's signing key is malformed")
	}
	wrapKey, err := keywrap.ParsePublicKey(in.WrapKey)
	if err != nil {
		return nil, errors.New("the installation's wrapping key is malformed")
	}
	fileKey := make([]byte, keywrap.FileKeySize)
	rand.Read(fileKey)
	fileID := gvf.NewFileID()
	message, err := gvf.Prepare(gvf.Header{FileID: fileID, Origin: in.Origin, DeploymentID: in.DeploymentID, KeyID: in.KeyID})
	if err != nil {
		return nil, err
	}
	wrapped, err := keywrap.Wrap(wrapKey, fileKey, keywrap.Context{FileID: fileID, Purpose: keywrap.ToDeployment})
	if err != nil {
		return nil, err
	}
	mu.Lock()
	defer mu.Unlock()
	next++
	waiting[next] = pending{fileKey: fileKey, message: message, signingKey: bytes.Clone(in.SigningKey)}
	return &Prepared{Handle: next, FileID: fileID, Message: message, WrappedKey: wrapped}, nil
}

// Encrypt finishes protecting a file: it checks that signature is the
// installation's signature of the prepared header, then returns the .gvf.
// A handle works once, whether Encrypt succeeds or not.
func Encrypt(handle int, signature, plain []byte) ([]byte, error) {
	mu.Lock()
	p, ok := waiting[handle]
	delete(waiting, handle)
	mu.Unlock()
	if !ok {
		return nil, errors.New("this file was not prepared, or has already been encrypted")
	}
	if !sign.Verify(p.signingKey, gvf.SigContext, p.message, signature) {
		return nil, errors.New("the installation returned a signature that is not its own")
	}
	var out bytes.Buffer
	out.Grow(len(plain) + len(plain)/4096 + 8192)
	if err := gvf.EncryptPrepared(&out, bytes.NewReader(plain), p.message, signature, p.fileKey); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// Discard abandons a prepared file, for example when registering it failed.
func Discard(handle int) {
	mu.Lock()
	delete(waiting, handle)
	mu.Unlock()
}
