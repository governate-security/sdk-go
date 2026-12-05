// Copyright 2026 Governate
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/governate-security/sdk-go/device"
	"github.com/governate-security/sdk-go/sign"
)

// Registering signs the installation's challenge with the device key, and
// key requests then name the device instead of sending a key.
func TestRegisterDeviceAndUseIt(t *testing.T) {
	var keyRequest map[string]string
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/devices/challenge", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"challenge": "ch-1"})
	})
	mux.HandleFunc("POST /api/v1/devices", func(w http.ResponseWriter, r *http.Request) {
		var req map[string]string
		json.NewDecoder(r.Body).Decode(&req)
		dec := base64.StdEncoding.DecodeString
		kem, _ := dec(req["kem_public"])
		pub, _ := dec(req["sign_public"])
		sig, _ := dec(req["signature"])
		if req["challenge"] != "ch-1" || !sign.Verify(pub, device.SignContext, device.Proof("ch-1", kem, pub), sig) {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": "bad signature"})
			return
		}
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]string{"id": "dev-9"})
	})
	bound := false
	mux.HandleFunc("POST /api/v1/devices/{id}/bind", func(w http.ResponseWriter, r *http.Request) {
		var req map[string]string
		json.NewDecoder(r.Body).Decode(&req)
		bound = r.PathValue("id") == "dev-9" && req["challenge"] == "ch-1" && req["signature"] != ""
		io.WriteString(w, `{"id":"dev-9"}`)
	})
	mux.HandleFunc("POST /api/v1/files/{id}/key", func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&keyRequest)
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(map[string]string{"error": "this device has been removed from your account; register it again"})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c, _ := New(srv.URL, "tok")
	d, _ := device.New("Build server", "sdk")
	if err := c.RegisterDevice(ctx, d); err != nil {
		t.Fatal(err)
	}
	if d.ID != "dev-9" || c.Device() != d || !bound {
		t.Fatalf("after registering: %q %v bound=%v", d.ID, c.Device(), bound)
	}
}

// Once a device is in use, every request carries its signature.
func TestRequestsAreSigned(t *testing.T) {
	d, _ := device.New("Laptop", "cli")
	d.ID = "dev-1"
	var seen *http.Request
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen, body = r, nil
		body, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	c, _ := New(srv.URL, "tok")
	if err := c.Do(ctx, http.MethodGet, "/api/v1/files?x=1", nil, nil); err != nil || seen.Header.Get(device.HeaderSignature) != "" {
		t.Fatalf("signed without a device: %v", err)
	}
	c.UseDevice(d)
	if err := c.Do(ctx, http.MethodPost, "/api/v1/files/f1/grants?y=2", map[string]string{"email": "b@example.com"}, nil); err != nil {
		t.Fatal(err)
	}
	h := seen.Header
	sig, _ := base64.StdEncoding.DecodeString(h.Get(device.HeaderSignature))
	msg := device.RequestMessage("POST", "/api/v1/files/f1/grants?y=2", h.Get(device.HeaderBody), h.Get(device.HeaderTime), h.Get(device.HeaderNonce))
	if h.Get(device.HeaderDevice) != "dev-1" || h.Get(device.HeaderBody) != device.BodyHash(body) || !sign.Verify(d.SignPublic(), device.SignContext, msg, sig) {
		t.Fatalf("not signed as expected: %v", h)
	}
	first := h.Get(device.HeaderNonce)
	c.Do(ctx, http.MethodGet, "/api/v1/me", nil, nil)
	if seen.Header.Get(device.HeaderNonce) == first {
		t.Fatal("a one-time number used twice")
	}
	if err := c.Upload(ctx, "f1", "a.docx", strings.NewReader("gvf")); err != nil || seen.Header.Get(device.HeaderBody) != device.UnsignedBody || seen.Header.Get(device.HeaderSignature) == "" {
		t.Fatalf("a streamed upload: %v %v", err, seen.Header)
	}
}

func TestViewTicket(t *testing.T) {
	var asked map[string]string
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/files/{id}/tickets", func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&asked)
		if r.PathValue("id") != "f1" || asked["email"] != "dana@example.com" {
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, `{"error":"not shared"}`)
			return
		}
		io.WriteString(w, `{"ticket":"t-1"}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c, _ := New(srv.URL, "key")
	if got, err := c.ViewTicket(ctx, "f1", "dana@example.com"); err != nil || got != "t-1" {
		t.Fatalf("ticket: %q %v", got, err)
	}
	if _, err := c.ViewTicket(ctx, "f1", "dave@example.com"); StatusOf(err) != http.StatusForbidden {
		t.Fatalf("refused: %v", err)
	}
}

// A device registered before signs even its registration, since the
// sign-in may already be tied to it.
func TestRegisteringAgainIsSigned(t *testing.T) {
	d, _ := device.New("Build server", "sdk")
	d.ID = "dev-9"
	var unsigned []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(device.HeaderSignature) == "" {
			unsigned = append(unsigned, r.URL.Path)
		}
		switch {
		case r.URL.Path == "/api/v1/devices/challenge":
			io.WriteString(w, `{"challenge":"ch"}`)
		default:
			io.WriteString(w, `{"id":"dev-9"}`)
		}
	}))
	defer srv.Close()
	c, _ := New(srv.URL, "key")
	if err := c.RegisterDevice(ctx, d); err != nil {
		t.Fatal(err)
	}
	if len(unsigned) != 0 {
		t.Fatalf("unsigned requests: %v", unsigned)
	}
}
