// Copyright 2026 Governate
// SPDX-License-Identifier: Apache-2.0

// Package gvf reads and writes version 3 .gvf files.
//
// A .gvf holds encrypted content and a signed header naming the deployment
// that issued it and the algorithms used. It never holds the file key: that
// lives in the deployment's key store and is released, wrapped, to authorized
// recipients.
//
// Layout:
//
//	"GVF3" | header length (uint32, big endian) | header (JSON)
//	| signature length (uint32) | ML-DSA-87 signature | encrypted chunks
//
// The signature covers everything before it. Content is AES-256-GCM in fixed
// size chunks under a key derived with HKDF-SHA384; every chunk is bound to
// the header and to its position, so a changed header, or reordered, dropped
// or truncated chunks, fail to decrypt.
package gvf

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/url"
	"time"

	"github.com/governate-security/sdk-go/sign"
)

const (
	magic = "GVF3"

	// Version is the header version this package writes and accepts.
	Version = 3

	// SigContext is the purpose every header signature is bound to.
	SigContext = "governate/v3/gvf-header"
	// The algorithms a file declares. They are fixed; the header states them
	// so that anyone holding a file can see what protects it.
	SignatureAlgorithm = sign.Algorithm
	KeyDerivation      = "HKDF-SHA384"
	ContentCipher      = "AES-256-GCM"

	// DefaultChunkSize is the plaintext size of each encrypted chunk.
	DefaultChunkSize = 64 << 10
	minChunkSize     = 4 << 10
	maxChunkSize     = 4 << 20

	maxHeaderSize   = 64 << 10
	fileKeySize     = 32
	noncePrefixSize = 7
	contentInfo     = "governate/v3/gvf-content"
)

// Header is the signed, unencrypted part of a file. Everything in it is
// visible to anyone holding the file, so it carries no secrets and no
// document metadata such as the original file name.
type Header struct {
	Version      int       `json:"v"`
	FileID       string    `json:"file_id"`
	Origin       string    `json:"origin"`        // deployment address the file opens at
	DeploymentID string    `json:"deployment_id"` // stable across address changes
	KeyID        string    `json:"key_id"`        // which deployment key signed this header
	Created      time.Time `json:"created"`
	ChunkSize    int       `json:"chunk_size"`
	NoncePrefix  []byte    `json:"nonce_prefix"`
	// What protects this file. Set by Encrypt; checked on Open.
	Signature string `json:"sig_alg"`
	KDF       string `json:"kdf"`
	Cipher    string `json:"cipher"`
}

// SignFunc signs a header on behalf of the deployment: an ML-DSA-87 signature
// of message under SigContext. Clients that encrypt locally obtain the
// signature from the deployment.
type SignFunc func(message []byte) (signature []byte, err error)

// NewFileID returns a random file identifier.
func NewFileID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return fmt.Sprintf("%x", b)
}

// ValidateOrigin checks that origin is a bare https address: scheme and host,
// optional port, nothing else. Plain http is accepted only for loopback
// addresses, for local development.
func ValidateOrigin(origin string) error {
	u, err := url.Parse(origin)
	if err != nil {
		return fmt.Errorf("gvf: origin: %w", err)
	}
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return errors.New("gvf: origin must be scheme and host only")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		if ip := net.ParseIP(host); host == "localhost" || (ip != nil && ip.IsLoopback()) {
			return nil
		}
		return errors.New("gvf: origin must use https")
	default:
		return errors.New("gvf: origin must use https")
	}
}

func (h *Header) validate() error {
	if h.Version != Version {
		return fmt.Errorf("gvf: unsupported version %d", h.Version)
	}
	if h.FileID == "" || h.DeploymentID == "" || h.KeyID == "" {
		return errors.New("gvf: header is missing file_id, deployment_id or key_id")
	}
	if err := ValidateOrigin(h.Origin); err != nil {
		return err
	}
	if h.ChunkSize < minChunkSize || h.ChunkSize > maxChunkSize {
		return fmt.Errorf("gvf: chunk size %d out of range", h.ChunkSize)
	}
	if len(h.NoncePrefix) != noncePrefixSize {
		return errors.New("gvf: bad nonce prefix")
	}
	if h.Signature != SignatureAlgorithm || h.KDF != KeyDerivation || h.Cipher != ContentCipher {
		return errors.New("gvf: the file declares algorithms this version does not use")
	}
	return nil
}

// Encrypt writes src to dst as a .gvf. It fills in Version, Created, ChunkSize
// and NoncePrefix when they are unset; the caller supplies FileID, Origin,
// DeploymentID and KeyID. fileKey must be 32 random bytes used for this file
// only.
func Encrypt(dst io.Writer, src io.Reader, h Header, fileKey []byte, signer SignFunc) error {
	if signer == nil {
		return errors.New("gvf: a header signer is required")
	}
	message, err := Prepare(h)
	if err != nil {
		return err
	}
	sig, err := signer(message)
	if err != nil {
		return err // the signer's own error says what went wrong
	}
	return EncryptPrepared(dst, src, message, sig, fileKey)
}

// Prepare is the first of two steps for callers that cannot sign inline, such
// as a browser that must ask the deployment for the signature. It completes
// the header and returns the message the deployment signs. EncryptPrepared is
// the second step.
func Prepare(h Header) ([]byte, error) {
	if h.Version == 0 {
		h.Version = Version
	}
	if h.Created.IsZero() {
		h.Created = time.Now().UTC().Truncate(time.Second)
	}
	if h.ChunkSize == 0 {
		h.ChunkSize = DefaultChunkSize
	}
	if h.NoncePrefix == nil {
		h.NoncePrefix = make([]byte, noncePrefixSize)
		rand.Read(h.NoncePrefix)
	}
	h.Signature, h.KDF, h.Cipher = SignatureAlgorithm, KeyDerivation, ContentCipher
	if err := h.validate(); err != nil {
		return nil, err
	}
	hdr, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	if len(hdr) > maxHeaderSize {
		return nil, errors.New("gvf: header too large")
	}
	message := append([]byte(magic), binary.BigEndian.AppendUint32(nil, uint32(len(hdr)))...)
	return append(message, hdr...), nil
}

// EncryptPrepared writes src to dst as a .gvf, given a message from Prepare
// and the deployment's signature of it. The signature is not checked here;
// callers that receive it over a network verify it first.
func EncryptPrepared(dst io.Writer, src io.Reader, message, sig, fileKey []byte) error {
	h, err := HeaderFromSigningMessage(message)
	if err != nil {
		return err
	}
	if len(sig) != sign.SignatureSize {
		return errors.New("gvf: signer returned a signature of the wrong size")
	}
	aead, aad, err := contentCipher(fileKey, message)
	if err != nil {
		return err
	}
	if _, err := dst.Write(message); err != nil {
		return err
	}
	if _, err := dst.Write(binary.BigEndian.AppendUint32(nil, uint32(len(sig)))); err != nil {
		return err
	}
	if _, err := dst.Write(sig); err != nil {
		return err
	}

	br := bufio.NewReaderSize(src, h.ChunkSize)
	buf := make([]byte, h.ChunkSize)
	out := make([]byte, 0, h.ChunkSize+aead.Overhead())
	for i := uint32(0); ; i++ {
		n, err := io.ReadFull(br, buf)
		last := false
		switch {
		case err == io.EOF || err == io.ErrUnexpectedEOF:
			last = true
		case err != nil:
			return err
		default:
			if _, perr := br.Peek(1); perr == io.EOF {
				last = true
			} else if perr != nil {
				return perr
			}
		}
		ct := aead.Seal(out[:0], chunkNonce(h.NoncePrefix, i, last), buf[:n], aad)
		if _, err := dst.Write(ct); err != nil {
			return err
		}
		if last {
			return nil
		}
		if i == math.MaxUint32 {
			return errors.New("gvf: file too large")
		}
	}
}

// File is an opened .gvf whose header has been read but not yet trusted.
type File struct {
	Header Header

	signed []byte // magic, length and header exactly as stored
	sig    []byte
	body   io.Reader
}

// Open reads the header of a .gvf. It checks structure only: call Verify
// before trusting any header field, including Origin.
func Open(r io.Reader) (*File, error) {
	prefix := make([]byte, len(magic)+4)
	if _, err := io.ReadFull(r, prefix); err != nil {
		return nil, errors.New("gvf: not a .gvf file")
	}
	if string(prefix[:len(magic)]) != magic {
		return nil, errors.New("gvf: not a version 3 .gvf file")
	}
	n := binary.BigEndian.Uint32(prefix[len(magic):])
	if n == 0 || n > maxHeaderSize {
		return nil, errors.New("gvf: bad header length")
	}
	hdr := make([]byte, n)
	var err error
	if _, err = io.ReadFull(r, hdr); err != nil {
		return nil, errors.New("gvf: truncated header")
	}
	sigLen := make([]byte, 4)
	if _, err = io.ReadFull(r, sigLen); err != nil || binary.BigEndian.Uint32(sigLen) != sign.SignatureSize {
		return nil, errors.New("gvf: bad or truncated signature")
	}
	sig := make([]byte, sign.SignatureSize)
	if _, err := io.ReadFull(r, sig); err != nil {
		return nil, errors.New("gvf: truncated signature")
	}

	f := &File{signed: append(prefix, hdr...), sig: sig, body: r}
	if f.Header, err = parseHeader(hdr); err != nil {
		return nil, err
	}
	return f, nil
}

func parseHeader(hdr []byte) (Header, error) {
	var h Header
	dec := json.NewDecoder(bytes.NewReader(hdr))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&h); err != nil {
		return Header{}, fmt.Errorf("gvf: bad header: %w", err)
	}
	if err := h.validate(); err != nil {
		return Header{}, err
	}
	return h, nil
}

// HeaderFromSigningMessage parses the message a SignFunc is asked to sign.
// A deployment uses it to inspect a header before agreeing to sign it.
func HeaderFromSigningMessage(message []byte) (Header, error) {
	if len(message) < len(magic)+4 || string(message[:len(magic)]) != magic {
		return Header{}, errors.New("gvf: not a header signing message")
	}
	hdr := message[len(magic)+4:]
	if n := binary.BigEndian.Uint32(message[len(magic):]); n == 0 || n > maxHeaderSize || int(n) != len(hdr) {
		return Header{}, errors.New("gvf: not a header signing message")
	}
	return parseHeader(hdr)
}

// Verify checks the header signature against the deployment's public key.
func (f *File) Verify(public []byte) error {
	if !sign.Verify(public, SigContext, f.signed, f.sig) {
		return errors.New("gvf: header signature is not valid for this deployment")
	}
	return nil
}

// Decrypt writes the decrypted content to dst. Nothing written to dst should
// be acted on until Decrypt returns nil: an error means the file is damaged,
// truncated or the key is wrong. Decrypt can be called once.
func (f *File) Decrypt(dst io.Writer, fileKey []byte) error {
	aead, aad, err := contentCipher(fileKey, f.signed)
	if err != nil {
		return err
	}
	size := f.Header.ChunkSize + aead.Overhead()
	br := bufio.NewReaderSize(f.body, size)
	buf := make([]byte, size)
	for i := uint32(0); ; i++ {
		n, err := io.ReadFull(br, buf)
		last := false
		switch {
		case err == io.EOF:
			return errors.New("gvf: file is truncated")
		case err == io.ErrUnexpectedEOF:
			last = true
		case err != nil:
			return err
		default:
			if _, perr := br.Peek(1); perr == io.EOF {
				last = true
			} else if perr != nil {
				return perr
			}
		}
		pt, err := aead.Open(buf[:0], chunkNonce(f.Header.NoncePrefix, i, last), buf[:n], aad)
		if err != nil {
			return errors.New("gvf: decryption failed: wrong key, or the file is damaged or truncated")
		}
		if _, err := dst.Write(pt); err != nil {
			return err
		}
		if last {
			return nil
		}
		if i == math.MaxUint32 {
			return errors.New("gvf: file too large")
		}
	}
}

// contentCipher derives the content key from the file key and returns the
// data every chunk is bound to: a hash of the stored header.
func contentCipher(fileKey, signed []byte) (cipher.AEAD, []byte, error) {
	if len(fileKey) != fileKeySize {
		return nil, nil, fmt.Errorf("gvf: file key must be %d bytes", fileKeySize)
	}
	key, err := hkdf.Key(sha512.New384, fileKey, nil, contentInfo, 32)
	if err != nil {
		return nil, nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	aad := sha512.Sum384(signed)
	return aead, aad[:], nil
}

// chunkNonce is prefix | chunk index | last-chunk flag. The flag makes
// truncation at a chunk boundary detectable.
func chunkNonce(prefix []byte, index uint32, last bool) []byte {
	nonce := make([]byte, 0, 12)
	nonce = append(nonce, prefix...)
	nonce = binary.BigEndian.AppendUint32(nonce, index)
	if last {
		return append(nonce, 1)
	}
	return append(nonce, 0)
}
