// Copyright 2026 Governate
// SPDX-License-Identifier: Apache-2.0

// Command show-in-page is a small website that shows a protected document
// to the people allowed to see it. Nobody sees anything before signing in:
// the first page is a sign-in screen, and people sign in through your
// Governate server, like "Sign in with Google", so the server itself knows
// who is looking.
//
//	export GOVERNATE_ADDRESS=https://docs.example.com
//	export GOVERNATE_KEY=gvk_...   # a key that may sign people in and show them files
//	export GOVERNATE_FILE=0123...  # the file's ID; the person signing in must be its owner or shared on it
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
// How it fits together:
//
//  1. /auth/start sends the person to your Governate server to sign in,
//     with a random state kept in a cookie.
//  2. They come back to /auth/callback with a one-time code. This server
//     checks the state and exchanges the code, with its API key, for a
//     person token: your Governate server's word on who they are. The token
//     stays here, in the person's session; the browser gets only a session
//     cookie.
//  3. Each time the page is drawn, this server asks for a ticket with that
//     token. Your Governate server decides whether that person may see the
//     file now, and the view counts as their opening it.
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

const style = `<style>
body { font: 16px/1.5 system-ui, sans-serif; margin: 0; background: #f4f4f2; color: #111; }
main { max-width: 1100px; margin: 0 auto; padding: 24px; }
.card { max-width: 380px; margin: 15vh auto; padding: 32px; background: #fff; border: 1px solid #ddd; }
.card h1 { margin: 0 0 8px; font-size: 1.3rem; }
.card p { margin: 0 0 24px; color: #555; }
button { font: inherit; padding: 10px 16px; border: 1px solid #111; background: #111; color: #fff; cursor: pointer; }
.card button { width: 100%; }
header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px; }
header form button { background: none; color: #111; padding: 6px 12px; }
.note { color: #a00; }
</style>`

// signIn is the only page anyone sees before signing in. It loads nothing
// from your Governate server.
var signIn = template.Must(template.New("signin").Parse(`<!doctype html>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in · Board minutes</title>` + style + `
<div class="card">
  <h1>Board minutes</h1>
  <p>Sign in with your organisation's Governate account to read them.</p>
  {{if .}}<p class="note">{{.}}</p>{{end}}
  <form method="post" action="/auth/start"><button>Sign in with Governate</button></form>
</div>
`))

// document is the page of someone signed in.
var document = template.Must(template.New("document").Parse(`<!doctype html>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Board minutes</title>` + style + `
<script src="{{.Address}}/embed.js"></script>
<main>
  <header>
    <strong>Board minutes</strong>
    <form method="post" action="/auth/signout">{{.Email}} <button>Sign out</button></form>
  </header>
  <governate-file {{if .Ticket}}ticket="{{.Ticket}}"{{end}} style="width: 100%; height: 80vh">
    <p>You do not have access to this document. {{.Why}}</p>
  </governate-file>
</main>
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
	render := func(w http.ResponseWriter, t *template.Template, data any) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		t.Execute(w, data)
	}

	// 1. Send the person to sign in. The state comes back unchanged, and
	// proves the answer belongs to this browser.
	http.HandleFunc("POST /auth/start", func(w http.ResponseWriter, r *http.Request) {
		state := random()
		where, err := gv.SignInURL(r.Context(), callback, state)
		if err != nil {
			log.Print(err)
			render(w, signIn, "Signing in is not available now.")
			return
		}
		cookie(w, "state", state, 600)
		http.Redirect(w, r, where, http.StatusSeeOther)
	})

	// 2. Back from signing in: check the state, and exchange the code for
	// who it is.
	http.HandleFunc("GET /auth/callback", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		state, err := r.Cookie("state")
		cookie(w, "state", "", -1)
		switch {
		case err != nil || state.Value == "" || q.Get("state") != state.Value:
			render(w, signIn, "That sign-in did not start here. Sign in again.")
			return
		case q.Get("error") != "":
			render(w, signIn, "You chose not to sign in.")
			return
		}
		person, err := gv.SignIn(r.Context(), q.Get("code"), callback)
		if err != nil {
			log.Print(err)
			render(w, signIn, "Signing in did not work. Sign in again.")
			return
		}
		id := random()
		mu.Lock()
		sessions[id] = person
		mu.Unlock()
		cookie(w, "session", id, int(time.Until(person.Expires).Seconds()))
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})

	http.HandleFunc("POST /auth/signout", func(w http.ResponseWriter, r *http.Request) {
		if person, ok := endSession(r); ok {
			_ = gv.SignOut(r.Context(), person.Token)
		}
		cookie(w, "session", "", -1)
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})

	// 3. The page: a sign-in screen until the person signs in, then the
	// document, with a fresh ticket each time it is drawn.
	http.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		person, ok := signedIn(r)
		if !ok {
			render(w, signIn, "")
			return
		}
		ticket, err := gv.TicketFor(r.Context(), file, person.Token)
		data := struct{ Address, Email, Ticket, Why string }{Address: gv.Address(), Email: person.Email, Ticket: ticket}
		switch {
		case err == nil:
		case client.StatusOf(err) == http.StatusUnauthorized:
			// Their sign-in has ended.
			endSession(r)
			cookie(w, "session", "", -1)
			render(w, signIn, "Your sign-in has ended. Sign in again.")
			return
		default:
			// Not shared with them, past its dates, out of opens, or the
			// program is not set up: your Governate server says which.
			data.Why = err.Error()
			log.Print(err)
		}
		render(w, document, data)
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

func endSession(r *http.Request) (client.Person, bool) {
	c, err := r.Cookie("session")
	if err != nil {
		return client.Person{}, false
	}
	mu.Lock()
	defer mu.Unlock()
	p, ok := sessions[c.Value]
	delete(sessions, c.Value)
	return p, ok
}

func random() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}
