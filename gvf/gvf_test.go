// Copyright 2026 Governate
// SPDX-License-Identifier: Apache-2.0

package gvf

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/governate-security/sdk-go/sign"
)

type fixture struct {
	pub     []byte
	priv    *sign.PrivateKey
	fileKey []byte
}

func newFixture(t testing.TB) fixture {
	t.Helper()
	priv, err := sign.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	k := make([]byte, 32)
	rand.Read(k)
	return fixture{priv.Public(), priv, k}
}

func (f fixture) sign(msg []byte) ([]byte, error) { return f.priv.Sign(SigContext, msg) }

func (f fixture) header() Header {
	return Header{
		FileID:       NewFileID(),
		Origin:       "https://docs.example.com",
		DeploymentID: "dep-1",
		KeyID:        "k1",
		ChunkSize:    minChunkSize,
	}
}

func (f fixture) encrypt(t *testing.T, plain []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := Encrypt(&out, bytes.NewReader(plain), f.header(), f.fileKey, f.sign); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func decrypt(data []byte, pub []byte, key []byte) ([]byte, error) {
	file, err := Open(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	if err := file.Verify(pub); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := file.Decrypt(&out, key); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func TestRoundTripSizes(t *testing.T) {
	f := newFixture(t)
	for _, size := range []int{0, 1, minChunkSize - 1, minChunkSize, minChunkSize + 1, 3 * minChunkSize, 3*minChunkSize + 7} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			plain := make([]byte, size)
			rand.Read(plain)
			enc := f.encrypt(t, plain)
			if size >= 16 && bytes.Contains(enc, plain[:16]) {
				t.Fatal("ciphertext contains plaintext")
			}
			if bytes.Contains(enc, f.fileKey) {
				t.Fatal("file contains its own key")
			}
			got, err := decrypt(enc, f.pub, f.fileKey)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, plain) {
				t.Fatal("round trip differs")
			}
		})
	}
}

func TestHeaderFieldsSurvive(t *testing.T) {
	f := newFixture(t)
	file, err := Open(bytes.NewReader(f.encrypt(t, []byte("hello"))))
	if err != nil {
		t.Fatal(err)
	}
	if file.Header.Origin != "https://docs.example.com" || file.Header.DeploymentID != "dep-1" || file.Header.Version != Version {
		t.Fatalf("unexpected header: %+v", file.Header)
	}
}

func TestRejectsTampering(t *testing.T) {
	f := newFixture(t)
	other := newFixture(t)
	plain := make([]byte, 3*minChunkSize)
	rand.Read(plain)
	enc := f.encrypt(t, plain)
	chunk := minChunkSize + 16
	bodyStart := len(enc) - 3*chunk

	flip := func(i int) []byte {
		b := bytes.Clone(enc)
		b[i] ^= 1
		return b
	}
	swapped := bytes.Clone(enc)
	copy(swapped[bodyStart:], enc[bodyStart+chunk:bodyStart+2*chunk])
	copy(swapped[bodyStart+chunk:], enc[bodyStart:bodyStart+chunk])

	cases := []struct {
		name string
		data []byte
		pub  []byte
		key  []byte
	}{
		{"wrong file key", enc, f.pub, other.fileKey},
		{"wrong deployment key", enc, other.pub, f.fileKey},
		{"header byte changed", flip(12), f.pub, f.fileKey},
		{"signature byte changed", flip(bodyStart - 1), f.pub, f.fileKey},
		{"content byte changed", flip(bodyStart + 5), f.pub, f.fileKey},
		{"last chunk dropped", enc[:len(enc)-chunk], f.pub, f.fileKey},
		{"cut mid chunk", enc[:len(enc)-10], f.pub, f.fileKey},
		{"all content dropped", enc[:bodyStart], f.pub, f.fileKey},
		{"chunks swapped", swapped, f.pub, f.fileKey},
		{"trailing data", append(bytes.Clone(enc), 0), f.pub, f.fileKey},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := decrypt(c.data, c.pub, c.key); err == nil {
				t.Fatal("decrypt succeeded, want failure")
			}
		})
	}
}

// A changed header must break decryption even when the signature is not
// checked, because every chunk is bound to the stored header.
func TestHeaderBoundToContent(t *testing.T) {
	f := newFixture(t)
	enc := f.encrypt(t, []byte("secret"))
	i := bytes.Index(enc, []byte("docs.example.com"))
	enc[i] = 'x'
	file, err := Open(bytes.NewReader(enc))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := file.Decrypt(&out, f.fileKey); err == nil {
		t.Fatal("decrypted content under a modified header")
	}
}

func TestValidateOrigin(t *testing.T) {
	good := []string{"https://docs.example.com", "https://docs.example.com:8443", "https://docs.example.com/", "http://localhost:8080", "http://127.0.0.1:8080"}
	bad := []string{"", "docs.example.com", "http://docs.example.com", "https://user@docs.example.com", "https://docs.example.com/path", "https://docs.example.com?x=1", "https://docs.example.com#f", "javascript:alert(1)", "ftp://docs.example.com"}
	for _, o := range good {
		if err := ValidateOrigin(o); err != nil {
			t.Errorf("%q rejected: %v", o, err)
		}
	}
	for _, o := range bad {
		if err := ValidateOrigin(o); err == nil {
			t.Errorf("%q accepted", o)
		}
	}
}

func TestEncryptRejectsBadInput(t *testing.T) {
	f := newFixture(t)
	var out bytes.Buffer
	src := bytes.NewReader(nil)

	h := f.header()
	h.Origin = "http://evil.example.com"
	if err := Encrypt(&out, src, h, f.fileKey, f.sign); err == nil {
		t.Error("accepted a non-https origin")
	}
	if err := Encrypt(&out, src, f.header(), f.fileKey[:16], f.sign); err == nil {
		t.Error("accepted a short file key")
	}
	if err := Encrypt(&out, src, f.header(), f.fileKey, nil); err == nil {
		t.Error("accepted a missing signer")
	}
	h = f.header()
	h.FileID = ""
	if err := Encrypt(&out, src, h, f.fileKey, f.sign); err == nil {
		t.Error("accepted an empty file ID")
	}
}

func TestOpenRejectsGarbage(t *testing.T) {
	for _, data := range [][]byte{nil, []byte("GVF"), []byte("GVF2\x00\x00\x00\x02{}"), []byte("GVF3\xff\xff\xff\xff"), []byte("GVF3\x00\x00\x00\x02{}")} {
		if _, err := Open(bytes.NewReader(data)); err == nil {
			t.Errorf("opened %q", data)
		}
	}
}

func TestHeaderFromSigningMessage(t *testing.T) {
	f := newFixture(t)
	var seen []byte
	sign := func(msg []byte) ([]byte, error) {
		seen = bytes.Clone(msg)
		return f.sign(msg)
	}
	want := f.header()
	var out bytes.Buffer
	if err := Encrypt(&out, bytes.NewReader([]byte("x")), want, f.fileKey, sign); err != nil {
		t.Fatal(err)
	}
	got, err := HeaderFromSigningMessage(seen)
	if err != nil {
		t.Fatal(err)
	}
	if got.FileID != want.FileID || got.Origin != want.Origin || got.DeploymentID != want.DeploymentID {
		t.Fatalf("unexpected header %+v", got)
	}
	for _, bad := range [][]byte{nil, []byte("hello"), seen[:len(seen)-1], append(bytes.Clone(seen), 'x'), seen[4:]} {
		if _, err := HeaderFromSigningMessage(bad); err == nil {
			t.Errorf("accepted malformed message of %d bytes", len(bad))
		}
	}
}

// A file says what protects it, and the signature is ML-DSA-87's size.
func TestFileDeclaresItsAlgorithms(t *testing.T) {
	f := newFixture(t)
	enc := f.encrypt(t, []byte("hello"))
	if string(enc[:4]) != "GVF3" {
		t.Fatalf("magic %q", enc[:4])
	}
	n := binary.BigEndian.Uint32(enc[4:8])
	var declared map[string]any
	if err := json.Unmarshal(enc[8:8+n], &declared); err != nil {
		t.Fatal(err)
	}
	if declared["sig_alg"] != "ML-DSA-87" || declared["kdf"] != "HKDF-SHA384" || declared["cipher"] != "AES-256-GCM" || declared["v"] != float64(3) {
		t.Fatalf("declared algorithms: %v", declared)
	}
	if got := binary.BigEndian.Uint32(enc[8+n : 12+n]); got != 4627 {
		t.Fatalf("signature length %d, want 4627 (ML-DSA-87)", got)
	}

	// A header claiming other algorithms is refused, whoever signed it.
	h := f.header()
	h.Version, h.NoncePrefix = Version, make([]byte, noncePrefixSize)
	h.Signature, h.KDF, h.Cipher = "Ed25519", "HKDF-SHA256", ContentCipher
	if err := h.validate(); err == nil {
		t.Fatal("accepted a header declaring Ed25519 and SHA-256")
	}
}

// The two-step form used by the browser produces a file the one-step reader
// accepts, and refuses a signature of the wrong size.
func TestPrepareThenEncrypt(t *testing.T) {
	f := newFixture(t)
	message, err := Prepare(f.header())
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := f.sign(message)
	plain := bytes.Repeat([]byte("two steps "), 3000)
	var out bytes.Buffer
	if err := EncryptPrepared(&out, bytes.NewReader(plain), message, sig, f.fileKey); err != nil {
		t.Fatal(err)
	}
	got, err := decrypt(out.Bytes(), f.pub, f.fileKey)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("two-step file does not open: %v", err)
	}
	if err := EncryptPrepared(&out, bytes.NewReader(plain), message, sig[:64], f.fileKey); err == nil {
		t.Error("accepted a short signature")
	}
	if err := EncryptPrepared(&out, bytes.NewReader(plain), []byte("not a message"), sig, f.fileKey); err == nil {
		t.Error("accepted a malformed message")
	}
	bad := f.header()
	bad.Origin = "http://evil.example.com"
	if _, err := Prepare(bad); err == nil {
		t.Error("prepared a header with a non-https address")
	}
}
