// Copyright 2026 Governate
// SPDX-License-Identifier: Apache-2.0

// Command show-in-page is a small website that shows a protected document
// to the people allowed to see it, and a placeholder to everyone else.
// People sign in to it through the Governate installation, like "Sign in
// with Google", so the installation itself knows who is looking.
//
//	export GOVERNATE_ADDRESS=https://docs.example.com
//	export GOVERNATE_KEY=gvk_...   # a key that may sign people in and show them files
//	export GOVERNATE_FILE=0123...  # the file's ID; it must be shared with the program
//	export PUBLIC_URL=https://example.trycloudflare.com   # this website's https address
//	go run ./examples/show-in-page
//
// It listens on 127.0.0.1:8000. To give it an https address from your own
// computer, start a tunnel to it and use the address the tunnel prints:
//
//	cloudflared tunnel --url http://127.0.0.1:8000
//	ngrok http 8000
//
// Under Programs, set up the program's website: PUBLIC_URL among its
// websites, and PUBLIC_URL/auth/callback among its sign-in return
// addresses.
//
// Three different things are at work:
//
//   - The API key says "this is the portal program". It stays on this
//     server and shows nothing to anyone by itself.
//   - The person signs in to the installation, which sends them back here
//     with a one-time code; this server exchanges it for a person token.
//   - For each page, the installation decides whether that person may see
//     that file now: the owner or someone it is shared with, within the
//     file's dates and its number of opens. Each view counts as one open.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"html/template"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/governate-security/sdk-go/client"
)

var page = template.Must(template.New("page").Parse(`<!doctype html>
<meta charset="utf-8">
<title>Board minutes</title>
<script src="{{.Address}}/embed.js"></script>
<h1>Board minutes</h1>
{{if .Email}}
<p>Signed in as {{.Email}}. <a href="/auth/signout">Sign out</a></p>
<governate-file {{if .Ticket}}ticket="{{.Ticket}}"{{end}} style="width: 100%; height: 640px">
  <p>You do not have access to this document. {{.Why}}</p>
</governate-file>
{{else}}
<p>{{.Why}}</p>
<p><a href="/auth/start">Sign in with Governate</a></p>
{{end}}
`))

// sessions are the people signed in to this website, by the cookie that
// names their session. A real website keeps them in its own session store.
var (
	mu       sync.Mutex
	sessions = map[string]client.Person{}
)

func main() {
	address, key, file := os.Getenv("GOVERNATE_ADDRESS"), os.Getenv("GOVERNATE_KEY"), os.Getenv("GOVERNATE_FILE")
	if address == "" || key == "" || file == "" {
		log.Fatal("set GOVERNATE_ADDRESS, GOVERNATE_KEY and GOVERNATE_FILE")
	}
	public := strings.TrimSuffix(os.Getenv("PUBLIC_URL"), "/")
	if !strings.HasPrefix(public, "https://") {
		log.Fatal("set PUBLIC_URL to this website's https address, for example a tunnel's")
	}
	callback := public + "/auth/callback"
	gv, err := client.New(address, key)
	if err != nil {
		log.Fatal(err)
	}
	cookie := func(w http.ResponseWriter, name, value string, maxAge int) {
		http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: maxAge, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	}
	show := func(w http.ResponseWriter, data any) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		page.Execute(w, data)
	}

	// Send the person to the installation to sign in. The state comes back
	// unchanged, and proves the answer belongs to this browser.
	http.HandleFunc("/auth/start", func(w http.ResponseWriter, r *http.Request) {
		state := random()
		where, err := gv.SignInURL(r.Context(), callback, state)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		cookie(w, "state", state, 600)
		http.Redirect(w, r, where, http.StatusFound)
	})

	// Back from signing in: exchange the code for who it is.
	http.HandleFunc("/auth/callback", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		state, err := r.Cookie("state")
		if err != nil || state.Value == "" || q.Get("state") != state.Value {
			http.Error(w, "this sign-in did not start in this browser; sign in again", http.StatusBadRequest)
			return
		}
		cookie(w, "state", "", -1)
		if q.Get("error") != "" {
			show(w, map[string]string{"Address": gv.Address(), "Why": "You chose not to sign in."})
			return
		}
		person, err := gv.SignIn(r.Context(), q.Get("code"), callback)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		id := random()
		mu.Lock()
		sessions[id] = person
		mu.Unlock()
		cookie(w, "session", id, int(time.Until(person.Expires).Seconds()))
		http.Redirect(w, r, "/", http.StatusFound)
	})

	http.HandleFunc("/auth/signout", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("session"); err == nil {
			mu.Lock()
			person, ok := sessions[c.Value]
			delete(sessions, c.Value)
			mu.Unlock()
			if ok {
				_ = gv.SignOut(r.Context(), person.Token)
			}
		}
		cookie(w, "session", "", -1)
		http.Redirect(w, r, "/", http.StatusFound)
	})

	http.HandleFunc("/{$}", func(w http.ResponseWriter, r *http.Request) {
		person, ok := signedIn(r)
		if !ok {
			show(w, map[string]string{"Address": gv.Address(), "Why": "Sign in to read the board minutes."})
			return
		}
		data := struct{ Address, Email, Ticket, Why string }{Address: gv.Address(), Email: person.Email}
		// A fresh ticket for each page view: it works once, within a minute.
		ticket, err := gv.TicketFor(r.Context(), file, person.Token)
		switch {
		case err == nil:
			data.Ticket = ticket
		case client.StatusOf(err) == http.StatusUnauthorized:
			// Their sign-in has ended: sign in again.
			http.Redirect(w, r, "/auth/start", http.StatusFound)
			return
		default:
			// Not shared with them, past its dates, out of opens, or the
			// program is not set up: the installation says which.
			data.Why = err.Error()
			log.Print(err)
		}
		show(w, data)
	})

	log.Printf("listening on 127.0.0.1:8000; open %s", public)
	log.Fatal(http.ListenAndServe("127.0.0.1:8000", nil))
}

func signedIn(r *http.Request) (client.Person, bool) {
	c, err := r.Cookie("session")
	if err != nil {
		return client.Person{}, false
	}
	mu.Lock()
	defer mu.Unlock()
	p, ok := sessions[c.Value]
	return p, ok
}

func random() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}
