// Copyright 2026 Governate
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/governate-security/sdk-go/gvf"
	"github.com/governate-security/sdk-go/keywrap"
	"github.com/governate-security/sdk-go/policy"
	"github.com/governate-security/sdk-go/sign"
)

var ctx = context.Background()

// fakeInstallation answers just enough of the API to exercise the client.
// The full exchange with a real server is tested in the server module.
type fakeInstallation struct {
	srv          *httptest.Server
	origin       string // what /deployment claims; defaults to the real address
	deployments  atomic.Int32
	lastAuth     atomic.Value
	lastUpload   atomic.Value
	storedPolicy atomic.Value
}

func newFake(t *testing.T) *fakeInstallation {
	f := &fakeInstallation{}
	signKey, _ := sign.GenerateKey()
	signPub := signKey.Public()
	wrap, _ := keywrap.GenerateKey()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/deployment", func(w http.ResponseWriter, _ *http.Request) {
		f.deployments.Add(1)
		origin := f.origin
		if origin == "" {
			origin = f.srv.URL
		}
		json.NewEncoder(w).Encode(map[string]string{
			"deployment_id": "GV-TEST", "origin": origin, "key_id": "k1",
			"signing_key": base64.StdEncoding.EncodeToString(signPub),
			"wrap_key":    base64.StdEncoding.EncodeToString(wrap.Public().Bytes()),
		})
	})
	mux.HandleFunc("POST /api/v1/login", func(w http.ResponseWriter, r *http.Request) {
		var req map[string]string
		json.NewDecoder(r.Body).Decode(&req)
		if req["password"] != "right" || req["client"] != "cli" || r.Header.Get("Content-Type") != "application/json" {
			w.WriteHeader(http.StatusUnauthorized)
			json.NewEncoder(w).Encode(map[string]string{"error": "wrong email or password"})
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"token": "tok-123"})
	})
	mux.HandleFunc("GET /api/v1/me", func(w http.ResponseWriter, r *http.Request) {
		f.lastAuth.Store(r.Header.Get("Authorization"))
		json.NewEncoder(w).Encode(map[string]string{"email": "a@example.com"})
	})
	mux.HandleFunc("POST /api/v1/empty", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /api/v1/broken", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		io.WriteString(w, "<html>proxy error</html>")
	})
	mux.HandleFunc("PUT /api/v1/files/{id}/content", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.lastUpload.Store(r.PathValue("id") + "|" + r.URL.Query().Get("name") + "|" + r.Header.Get("Authorization") + "|" + string(body))
		if r.URL.Query().Get("name") == "refused.docx" {
			w.WriteHeader(http.StatusConflict)
			json.NewEncoder(w).Encode(map[string]string{"error": "this file has already been uploaded"})
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("PUT /api/v1/files/{id}/policy", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.storedPolicy.Store(string(body))
	})
	mux.HandleFunc("GET /api/v1/files/{id}/policy", func(w http.ResponseWriter, _ *http.Request) {
		stored, _ := f.storedPolicy.Load().(string)
		io.WriteString(w, `{"policy":`+stored+`,"opens":{"c@example.com":2}}`)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func TestNewChecksTheAddress(t *testing.T) {
	for _, bad := range []string{"", "docs.example.com", "http://docs.example.com", "https://docs.example.com/path", "ftp://x"} {
		if _, err := New(bad, ""); err == nil {
			t.Errorf("accepted address %q", bad)
		}
	}
	c, err := New("https://docs.example.com/", "tok")
	if err != nil || c.Address() != "https://docs.example.com" || c.Token() != "tok" {
		t.Fatalf("New: %v %+v", err, c)
	}
}

func TestLoginAndAuthorizedCalls(t *testing.T) {
	f := newFake(t)
	if _, err := Login(ctx, f.srv.URL, "a@example.com", "wrong"); StatusOf(err) != 401 || err.Error() != "wrong email or password" {
		t.Fatalf("bad login: %v", err)
	}
	c, err := Login(ctx, f.srv.URL, "a@example.com", "right")
	if err != nil || c.Token() != "tok-123" {
		t.Fatalf("login: %v", err)
	}
	var me map[string]string
	if err := c.Do(ctx, http.MethodGet, "/api/v1/me", nil, &me); err != nil || me["email"] != "a@example.com" {
		t.Fatalf("me: %v %v", err, me)
	}
	if got := f.lastAuth.Load(); got != "Bearer tok-123" {
		t.Fatalf("authorization header = %q", got)
	}
	if err := c.Do(ctx, http.MethodPost, "/api/v1/empty", map[string]string{}, &me); err != nil {
		t.Fatalf("empty reply: %v", err)
	}
	// A refusal with no JSON body still becomes a readable error.
	err = c.Do(ctx, http.MethodGet, "/api/v1/broken", nil, nil)
	if StatusOf(err) != 502 || !strings.Contains(err.Error(), "502") {
		t.Fatalf("non-JSON error: %v", err)
	}
	if StatusOf(io.EOF) != 0 {
		t.Fatal("StatusOf reported a status for an unrelated error")
	}
}

func TestUnreachableServer(t *testing.T) {
	c, _ := New("http://127.0.0.1:1", "")
	err := c.Do(ctx, http.MethodGet, "/api/v1/me", nil, nil)
	if err == nil || StatusOf(err) != 0 || !strings.Contains(err.Error(), "cannot reach") {
		t.Fatalf("got %v", err)
	}
}

func TestDeploymentIsCheckedAndCached(t *testing.T) {
	f := newFake(t)
	c, _ := New(f.srv.URL, "")
	for range 3 {
		dep, err := c.Deployment(ctx)
		if err != nil || dep.ID != "GV-TEST" || dep.Origin != f.srv.URL || len(dep.SigningKey) != sign.PublicKeySize || dep.WrapKey == nil {
			t.Fatalf("deployment: %v %+v", err, dep)
		}
	}
	if n := f.deployments.Load(); n != 1 {
		t.Fatalf("deployment fetched %d times, want once", n)
	}

	// An installation that says its address is somewhere else is refused:
	// files protected through it would point at that other address.
	f2 := newFake(t)
	f2.origin = "https://elsewhere.example.com"
	c2, _ := New(f2.srv.URL, "")
	if _, err := c2.Deployment(ctx); err == nil || !strings.Contains(err.Error(), "elsewhere.example.com") {
		t.Fatalf("address mismatch not refused: %v", err)
	}
	if _, err := c2.Protect(ctx, io.Discard, strings.NewReader("x")); err == nil {
		t.Fatal("protected a file through an installation with a mismatched address")
	}
}

// A file from another installation is refused before any request is made.
func TestOpenRefusesFilesFromElsewhere(t *testing.T) {
	f := newFake(t)
	priv, _ := sign.GenerateKey()
	var file bytes.Buffer
	err := gvf.Encrypt(&file, strings.NewReader("secret"),
		gvf.Header{FileID: gvf.NewFileID(), Origin: "https://other.example.com", DeploymentID: "GV-OTHER", KeyID: "k"},
		make([]byte, 32), func(m []byte) ([]byte, error) { return priv.Sign(gvf.SigContext, m) })
	if err != nil {
		t.Fatal(err)
	}
	c, _ := New(f.srv.URL, "tok")
	var out bytes.Buffer
	_, err = c.Open(ctx, &out, &file)
	if err == nil || !strings.Contains(err.Error(), "other.example.com") || out.Len() != 0 {
		t.Fatalf("got %v, wrote %d bytes", err, out.Len())
	}
	if f.deployments.Load() != 0 {
		t.Fatal("the client contacted the installation about a file that is not its own")
	}
	if _, err := c.Open(ctx, &out, strings.NewReader("not a gvf")); err == nil {
		t.Fatal("opened garbage")
	}
}

func TestUpload(t *testing.T) {
	f := newFake(t)
	c, _ := New(f.srv.URL, "tok")
	if err := c.Upload(ctx, "abc", "Board report Q4.docx", strings.NewReader("ciphertext")); err != nil {
		t.Fatal(err)
	}
	if got := f.lastUpload.Load(); got != "abc|Board report Q4.docx|Bearer tok|ciphertext" {
		t.Fatalf("upload request = %q", got)
	}
	err := c.Upload(ctx, "abc", "refused.docx", strings.NewReader("x"))
	if StatusOf(err) != 409 || err.Error() != "this file has already been uploaded" {
		t.Fatalf("refused upload: %v", err)
	}
}

func TestPolicyRoundTrip(t *testing.T) {
	f := newFake(t)
	c, _ := New(f.srv.URL, "tok")
	want := policy.Policy{Print: true, ScreenWatermark: true, AccessCount: 3, AllowedDomains: []string{"example.com"}}
	if err := c.SetPolicy(ctx, "abc", want); err != nil {
		t.Fatal(err)
	}
	got, opens, err := c.Policy(ctx, "abc")
	if err != nil {
		t.Fatal(err)
	}
	if !got.Print || got.Edit || got.AccessCount != 3 || len(got.AllowedDomains) != 1 || opens["c@example.com"] != 2 {
		t.Fatalf("policy = %+v, opens = %v", got, opens)
	}
}
