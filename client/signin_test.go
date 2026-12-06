// Copyright 2026 Governate
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestSignIn(t *testing.T) {
	var asked []string
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/me", func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, "me")
		io.WriteString(w, `{"id":"p1","kind":"program"}`)
	})
	mux.HandleFunc("POST /api/v1/signin/token", func(w http.ResponseWriter, r *http.Request) {
		var req map[string]string
		json.NewDecoder(r.Body).Decode(&req)
		if req["code"] != "c1" || req["redirect_uri"] != "https://portal.example.com/cb" {
			w.WriteHeader(http.StatusBadRequest)
			io.WriteString(w, `{"error":"this code is not valid"}`)
			return
		}
		io.WriteString(w, `{"person":"gvp_x","email":"dana@example.com","expires":"2026-12-06T20:00:00Z"}`)
	})
	mux.HandleFunc("POST /api/v1/files/{id}/tickets", func(w http.ResponseWriter, r *http.Request) {
		var req map[string]string
		json.NewDecoder(r.Body).Decode(&req)
		if req["person"] != "gvp_x" {
			w.WriteHeader(http.StatusUnauthorized)
			io.WriteString(w, `{"error":"sign them in again"}`)
			return
		}
		io.WriteString(w, `{"ticket":"p1.t"}`)
	})
	mux.HandleFunc("POST /api/v1/signin/end", func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, "end")
		w.WriteHeader(http.StatusNoContent)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c, _ := New(srv.URL, "key")

	for range 2 {
		where, err := c.SignInURL(ctx, "https://portal.example.com/cb", "s&1")
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(where)
		q := u.Query()
		if u.Path != "/oauth/authorize" || q.Get("client_id") != "p1" || q.Get("redirect_uri") != "https://portal.example.com/cb" || q.Get("state") != "s&1" || q.Get("response_type") != "code" {
			t.Fatalf("sign-in address: %s", where)
		}
	}
	if strings.Join(asked, ",") != "me" {
		t.Fatalf("the program asked for more than once: %v", asked)
	}
	p, err := c.SignIn(ctx, "c1", "https://portal.example.com/cb")
	if err != nil || p.Token != "gvp_x" || p.Email != "dana@example.com" || p.Expires.IsZero() {
		t.Fatalf("signed in: %+v %v", p, err)
	}
	if _, err := c.SignIn(ctx, "c2", "https://portal.example.com/cb"); StatusOf(err) != http.StatusBadRequest {
		t.Fatalf("a bad code: %v", err)
	}
	if ticket, err := c.TicketFor(ctx, "f1", p.Token); err != nil || ticket != "p1.t" {
		t.Fatalf("ticket: %q %v", ticket, err)
	}
	if _, err := c.TicketFor(ctx, "f1", "gvp_old"); StatusOf(err) != http.StatusUnauthorized {
		t.Fatalf("an ended sign-in: %v", err)
	}
	if err := c.SignOut(ctx, p.Token); err != nil || asked[len(asked)-1] != "end" {
		t.Fatalf("signing out: %v", err)
	}

	// A person's own sign-in is not a program's.
	people := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"id":"u1","kind":"member"}`)
	}))
	defer people.Close()
	c2, _ := New(people.URL, "token")
	if _, err := c2.SignInURL(ctx, "https://x.example/cb", "s"); err == nil {
		t.Fatal("a person's token made a sign-in address")
	}
}
