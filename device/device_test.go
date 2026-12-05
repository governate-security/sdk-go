// Copyright 2026 Governate
// SPDX-License-Identifier: Apache-2.0

package device

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/governate-security/sdk-go/keywrap"
)

// The bytes a device signs to register. The server builds the same; this
// vector is checked on both sides.
func TestDeviceProofVector(t *testing.T) {
	got := hex.EncodeToString(Proof("abc", []byte{1}, []byte{2, 3}))
	want := hex.EncodeToString([]byte("governate/v1/device-register")) + "00000003616263" + "0000000101" + "000000020203"
	if got != want {
		t.Fatalf("proof = %s\nwant    %s", got, want)
	}
}

func TestDeviceKeepsItsKeys(t *testing.T) {
	d, err := New("Laptop", "cli")
	if err != nil {
		t.Fatal(err)
	}
	d.ID = "dev-1"
	saved, err := d.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := Unmarshal(saved)
	if err != nil {
		t.Fatal(err)
	}
	if back.ID != "dev-1" || back.Name != "Laptop" || back.Kind != "cli" || !bytes.Equal(back.KEMPublic(), d.KEMPublic()) || !bytes.Equal(back.SignPublic(), d.SignPublic()) {
		t.Fatalf("not the same device after saving: %+v", back)
	}
	if _, err := Unmarshal([]byte(`{"kem":"AAAA"}`)); err == nil {
		t.Fatal("a damaged device was read")
	}
}

func TestRegistrationSignatureAndFileKeys(t *testing.T) {
	d, _ := New("Laptop", "cli")
	sig, err := d.SignRegistration("ch")
	if err != nil || len(sig) == 0 {
		t.Fatalf("signing: %v", err)
	}
	if _, err := d.OpenFileKey("f1", []byte("not a wrapped key")); err == nil {
		t.Fatal("rubbish opened as a file key")
	}
	pub, _ := keywrap.ParsePublicKey(d.KEMPublic())
	fileKey := bytes.Repeat([]byte{7}, keywrap.FileKeySize)
	wrapped, err := keywrap.Wrap(pub, fileKey, keywrap.Context{FileID: "f1", Purpose: keywrap.ToRecipient})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := d.OpenFileKey("f1", wrapped); err != nil || !bytes.Equal(got, fileKey) {
		t.Fatalf("released key: %v", err)
	}
	if _, err := d.OpenFileKey("f2", wrapped); err == nil {
		t.Fatal("a key released for one file opened for another")
	}
}

func TestFingerprint(t *testing.T) {
	if got := Fingerprint([]byte("key")); len(got) != 19 || got[4] != ' ' {
		t.Fatalf("fingerprint %q", got)
	}
}

// The bytes an approving device signs. The server builds the same.
func TestApprovalMessageVector(t *testing.T) {
	got := hex.EncodeToString(ApprovalMessage("d1", []byte{9}))
	want := hex.EncodeToString([]byte("governate/v1/device-approve")) + "000000026431" + "0000000109"
	if got != want {
		t.Fatalf("approval = %s\nwant       %s", got, want)
	}
}

func TestBindMessageVector(t *testing.T) {
	got := hex.EncodeToString(BindMessage("ab"))
	want := hex.EncodeToString([]byte("governate/v1/device-bind")) + "000000026162"
	if got != want {
		t.Fatalf("bind = %s\nwant   %s", got, want)
	}
}

func TestRequestMessageVector(t *testing.T) {
	got := hex.EncodeToString(RequestMessage("GET", "/a", "h", "1", "n"))
	want := hex.EncodeToString([]byte("governate/v1/request")) + "00000003474554" + "000000022f61" + "0000000168" + "0000000131" + "000000016e"
	if got != want {
		t.Fatalf("request = %s\nwant      %s", got, want)
	}
	if BodyHash(nil) != BodyHash([]byte{}) || len(BodyHash(nil)) != 96 {
		t.Fatal("the hash of an empty body")
	}
}
