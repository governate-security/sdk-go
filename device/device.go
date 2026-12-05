// Copyright 2026 Governate
// SPDX-License-Identifier: Apache-2.0

// Package device is a machine, a program or a browser as an installation
// knows it. A device holds two key pairs whose private halves never leave it:
// ML-KEM-1024, to which the installation wraps the file keys it releases, and
// ML-DSA-87, with which the device proves it is itself.
package device

import (
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/governate-security/sdk-go/keywrap"
	"github.com/governate-security/sdk-go/sign"
)

// SignContext is the ML-DSA context of a device's signatures.
const SignContext = "governate/device"

// Device keeps its keys. Keep what Marshal returns as a secret, readable only
// by the person or program it belongs to.
type Device struct {
	ID   string // given by the installation when the device registers
	Name string
	Kind string // cli, sdk, browser, desktop or agent

	kem  *keywrap.PrivateKey
	sign *sign.PrivateKey
}

// New makes a device with fresh keys. It is not registered yet.
func New(name, kind string) (*Device, error) {
	k, err := keywrap.GenerateKey()
	if err != nil {
		return nil, err
	}
	s, err := sign.GenerateKey()
	if err != nil {
		return nil, err
	}
	return &Device{Name: name, Kind: kind, kem: k, sign: s}, nil
}

type saved struct {
	ID       string `json:"id,omitempty"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	KEM      []byte `json:"kem"`
	SignSeed []byte `json:"sign_seed"`
}

// Marshal writes the device, private keys included, for keeping.
func (d *Device) Marshal() ([]byte, error) {
	kem, err := d.kem.Bytes()
	if err != nil {
		return nil, err
	}
	return json.Marshal(saved{ID: d.ID, Name: d.Name, Kind: d.Kind, KEM: kem, SignSeed: d.sign.Seed()})
}

// Unmarshal reads a device written by Marshal.
func Unmarshal(data []byte) (*Device, error) {
	var s saved
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("device: %w", err)
	}
	k, err := keywrap.ParsePrivateKey(s.KEM)
	if err != nil {
		return nil, err
	}
	sk, err := sign.NewPrivateKey(s.SignSeed)
	if err != nil {
		return nil, fmt.Errorf("device: %w", err)
	}
	return &Device{ID: s.ID, Name: s.Name, Kind: s.Kind, kem: k, sign: sk}, nil
}

// KEMPublic and SignPublic are the public halves the installation records.
func (d *Device) KEMPublic() []byte  { return d.kem.Public().Bytes() }
func (d *Device) SignPublic() []byte { return d.sign.Public() }

// Proof is what a device signs to register: the installation's challenge,
// then the two public keys, each preceded by its length.
func Proof(challenge string, kemPublic, signPublic []byte) []byte {
	b := []byte("governate/v1/device-register")
	for _, f := range [][]byte{[]byte(challenge), kemPublic, signPublic} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(f)))
		b = append(b, f...)
	}
	return b
}

// SignRegistration signs the proof for challenge.
func (d *Device) SignRegistration(challenge string) ([]byte, error) {
	return d.sign.Sign(SignContext, Proof(challenge, d.KEMPublic(), d.SignPublic()))
}

// OpenFileKey unwraps a file key the installation released to this device.
func (d *Device) OpenFileKey(fileID string, wrapped []byte) ([]byte, error) {
	return keywrap.Unwrap(d.kem, wrapped, keywrap.Context{FileID: fileID, Purpose: keywrap.ToRecipient})
}

// Fingerprint names a signing key in a few characters a person can compare
// between two screens. The installation shows the same.
func Fingerprint(signPublic []byte) string {
	sum := sha512.Sum384(signPublic)
	h := hex.EncodeToString(sum[:8])
	return h[0:4] + " " + h[4:8] + " " + h[8:12] + " " + h[12:16]
}

// ApprovalMessage is what a device signs to approve another device of the
// same person: the new device's ID and signing key, each preceded by its
// length.
func ApprovalMessage(id string, signPublic []byte) []byte {
	b := []byte("governate/v1/device-approve")
	for _, f := range [][]byte{[]byte(id), signPublic} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(f)))
		b = append(b, f...)
	}
	return b
}

// SignApproval signs the approval of another device, given its ID and the
// signing key the installation shows for it.
func (d *Device) SignApproval(id string, signPublic []byte) ([]byte, error) {
	return d.sign.Sign(SignContext, ApprovalMessage(id, signPublic))
}

// BindMessage is what a device signs to tie a sign-in to itself: the
// installation's challenge, preceded by its length.
func BindMessage(challenge string) []byte {
	b := []byte("governate/v1/device-bind")
	b = binary.BigEndian.AppendUint32(b, uint32(len(challenge)))
	return append(b, challenge...)
}

// SignBind signs the tying of a sign-in to this device.
func (d *Device) SignBind(challenge string) ([]byte, error) {
	return d.sign.Sign(SignContext, BindMessage(challenge))
}

// Headers a signed request carries.
const (
	HeaderDevice    = "Governate-Device"
	HeaderTime      = "Governate-Time"
	HeaderNonce     = "Governate-Nonce"
	HeaderBody      = "Governate-Body" // the body's SHA-384 in hex, or "unsigned" for a streamed upload
	HeaderSignature = "Governate-Signature"
)

// UnsignedBody marks a streamed upload, whose body is not covered.
const UnsignedBody = "unsigned"

// BodyHash is how a request body is named in a signature.
func BodyHash(body []byte) string {
	sum := sha512.Sum384(body)
	return hex.EncodeToString(sum[:])
}

// RequestMessage is what a device signs for each request: the method, the
// path with its query, the body's hash, the time in Unix milliseconds and a
// one-time number, each preceded by its length.
func RequestMessage(method, uri, bodyHash, unixMillis, nonce string) []byte {
	b := []byte("governate/v1/request")
	for _, f := range []string{method, uri, bodyHash, unixMillis, nonce} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(f)))
		b = append(b, f...)
	}
	return b
}

// SignRequest signs one request.
func (d *Device) SignRequest(method, uri, bodyHash, unixMillis, nonce string) ([]byte, error) {
	return d.sign.Sign(SignContext, RequestMessage(method, uri, bodyHash, unixMillis, nonce))
}
