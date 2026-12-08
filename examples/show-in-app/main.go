// Copyright 2026 Governate
// SPDX-License-Identifier: Apache-2.0

// Command show-in-app is a small single-page website, a board portal, that
// shows several protected documents to the people allowed to see them.
// Nobody sees anything before signing in, and people sign in through your
// Governate server, so the server itself knows who is looking. Once signed
// in, a person sees the portal's documents and opens one at a time: those
// shared with them open, the others say why not. Share one with them in
// Governate and open it again, and it opens.
//
// Its settings are in a .env file, in the folder it is started from or in
// examples/show-in-app; see .env.example there. Values already set in the
// environment win.
//
//	cp examples/show-in-app/.env.example examples/show-in-app/.env   # then fill it in
//	go run ./examples/show-in-app
//
// It listens on 127.0.0.1 (port 8000 unless PORT says otherwise). A
// website showing files must have an https address; from your own
// computer, start a tunnel to it and put the address it prints in
// PUBLIC_URL:
//
//	cloudflared tunnel --url http://127.0.0.1:8000
//
// Under Programs, set up the program's website: PUBLIC_URL among its
// websites, and PUBLIC_URL/auth/callback among its sign-in return
// addresses.
//
// How it fits together:
//
//  1. /auth/start sends the person to your Governate server to sign in,
//     with a random state kept in a cookie.
//  2. They come back to /auth/callback with a one-time code, which this
//     server exchanges, with its API key, for a person token. The token
//     stays here, in the person's session; the browser gets only a session
//     cookie.
//  3. The page asks /api/session who is signed in and which documents the
//     portal has. Nothing is asked of your Governate server about them yet.
//  4. Opening a document asks /api/open, which asks your Governate server
//     for a ticket with the person's token. The server decides whether that
//     person may see that document now, and the view counts as one of their
//     opens; that is why the portal never checks documents in advance.
package main

import (
	"bufio"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/governate-security/sdk-go/client"
)

//go:embed web
var web embed.FS

// document is one of the portal's documents: a file on your Governate
// server, and what the portal calls it.
type document struct {
	ID    string `json:"id"`
	Title string `json:"title"`
}

// sessions are the people signed in to this website, by the cookie that
// names their session. A real website keeps them in its own session store.
var (
	mu       sync.Mutex
	sessions = map[string]client.Person{}
)

func main() {
	loadEnv(".env", "examples/show-in-app/.env")
	address, key := os.Getenv("GOVERNATE_ADDRESS"), os.Getenv("GOVERNATE_KEY")
	if address == "" || key == "" {
		log.Fatal("set GOVERNATE_ADDRESS and GOVERNATE_KEY in .env")
	}
	docs := parseDocuments(os.Getenv("GOVERNATE_FILES"))
	if len(docs) == 0 {
		log.Fatal("set GOVERNATE_FILES in .env: file IDs with their titles, such as 0123...=Board minutes, 4567...=Q4 forecast")
	}
	public := strings.TrimSuffix(os.Getenv("PUBLIC_URL"), "/")
	if !strings.HasPrefix(public, "https://") {
		log.Fatal("set PUBLIC_URL in .env to this website's https address, for example a tunnel's")
	}
	name := os.Getenv("APP_NAME")
	if name == "" {
		name = "Board Room"
	}
	port := os.Getenv("PORT")
	if port == "" {
		port = "8000"
	}
	callback := public + "/auth/callback"
	gv, err := client.New(address, key)
	if err != nil {
		log.Fatal(err)
	}

	cookie := func(w http.ResponseWriter, name, value string, maxAge int) {
		http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: maxAge, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	}
	// Back to the page, with a word for it to show.
	back := func(w http.ResponseWriter, r *http.Request, note string) {
		where := "/"
		if note != "" {
			where += "#note=" + note
		}
		http.Redirect(w, r, where, http.StatusSeeOther)
	}

	// The page itself: the same for everyone, it asks /api/session the rest.
	files, _ := fs.Sub(web, "web")
	static := http.FileServerFS(files)
	http.Handle("GET /", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		static.ServeHTTP(w, r)
	}))

	// 1. Send the person to sign in. The state comes back unchanged, and
	// proves the answer belongs to this browser.
	http.HandleFunc("POST /auth/start", func(w http.ResponseWriter, r *http.Request) {
		state := random()
		where, err := gv.SignInURL(r.Context(), callback, state)
		if err != nil {
			log.Print(err)
			back(w, r, "unavailable")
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
			back(w, r, "elsewhere")
			return
		case q.Get("error") != "":
			back(w, r, "declined")
			return
		}
		person, err := gv.SignIn(r.Context(), q.Get("code"), callback)
		if err != nil {
			log.Print(err)
			back(w, r, "failed")
			return
		}
		id := random()
		mu.Lock()
		sessions[id] = person
		mu.Unlock()
		cookie(w, "session", id, int(time.Until(person.Expires).Seconds()))
		back(w, r, "")
	})

	http.HandleFunc("POST /auth/signout", func(w http.ResponseWriter, r *http.Request) {
		if person, ok := endSession(r); ok {
			_ = gv.SignOut(r.Context(), person.Token)
		}
		cookie(w, "session", "", -1)
		back(w, r, "")
	})

	// 3. Who is signed in, and the portal's documents. Asks nothing of your
	// Governate server.
	http.HandleFunc("GET /api/session", func(w http.ResponseWriter, r *http.Request) {
		out := map[string]any{"name": name}
		if person, ok := signedIn(r); ok {
			out["person"] = map[string]any{"email": person.Email, "expires": person.Expires}
			out["documents"] = docs
			out["governate"] = gv.Address()
		}
		writeJSON(w, http.StatusOK, out)
	})

	// 4. Open one document: a ticket for the person, or why not. Each
	// ticket counts as one of their opens.
	http.HandleFunc("POST /api/open", func(w http.ResponseWriter, r *http.Request) {
		person, ok := signedIn(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Sign in first."})
			return
		}
		var req struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&req); err != nil || !known(docs, req.ID) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "The portal has no such document."})
			return
		}
		ticket, err := gv.TicketFor(r.Context(), req.ID, person.Token)
		switch status := client.StatusOf(err); {
		case err == nil:
			writeJSON(w, http.StatusOK, map[string]string{"ticket": ticket})
		case status == http.StatusUnauthorized:
			// Their sign-in has ended.
			endSession(r)
			cookie(w, "session", "", -1)
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Your sign-in has ended. Sign in again."})
		default:
			// Not shared with them, past its dates, out of opens, or the
			// program is not set up: your Governate server says which.
			log.Printf("%s, %s: %v", person.Email, req.ID, err)
			if status == 0 {
				status = http.StatusBadGateway
			}
			writeJSON(w, status, map[string]string{"error": reason(err)})
		}
	})

	log.Printf("%s: listening on 127.0.0.1:%s; open %s", name, port, public)
	log.Fatal(http.ListenAndServe("127.0.0.1:"+port, nil))
}

// reason is the Governate server's own words for why not.
func reason(err error) string {
	var e *client.Error
	if errors.As(err, &e) && e.Message != "" {
		return e.Message
	}
	return err.Error()
}

func known(docs []document, id string) bool {
	for _, d := range docs {
		if d.ID == id {
			return true
		}
	}
	return false
}

// parseDocuments reads "id=Title, id=Title". A file without a title is
// called Document 1, Document 2 and so on.
func parseDocuments(s string) []document {
	var out []document
	for _, part := range strings.Split(s, ",") {
		id, title, _ := strings.Cut(strings.TrimSpace(part), "=")
		id, title = strings.TrimSpace(id), strings.TrimSpace(title)
		if id == "" {
			continue
		}
		if title == "" {
			title = "Document " + strconv.Itoa(len(out)+1)
		}
		out = append(out, document{ID: id, Title: title})
	}
	return out
}

// loadEnv reads the first of the files that exists: KEY=value lines, with
// # comments and optional quotes. Values already in the environment win.
func loadEnv(paths ...string) {
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			k, v, ok := strings.Cut(strings.TrimPrefix(line, "export "), "=")
			if !ok {
				continue
			}
			k, v = strings.TrimSpace(k), strings.TrimSpace(v)
			if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
				v = v[1 : len(v)-1]
			}
			if _, set := os.LookupEnv(k); !set {
				os.Setenv(k, v)
			}
		}
		log.Printf("settings from %s", p)
		return
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func signedIn(r *http.Request) (client.Person, bool) {
	c, err := r.Cookie("session")
	if err != nil {
		return client.Person{}, false
	}
	mu.Lock()
	defer mu.Unlock()
	p, ok := sessions[c.Value]
	if ok && time.Now().After(p.Expires) {
		delete(sessions, c.Value)
		return client.Person{}, false
	}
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
