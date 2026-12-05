// Copyright 2026 Governate
// SPDX-License-Identifier: Apache-2.0

// Command show-in-page is a small website that shows a protected document
// to the people allowed to see it, and a placeholder to everyone else.
//
//	export GOVERNATE_ADDRESS=https://docs.example.com
//	export GOVERNATE_KEY=gvk_...   # a key with Show files in its own pages
//	export GOVERNATE_FILE=0123...  # the file's ID; the program must have the file
//	go run ./examples/show-in-page
//	open http://localhost:8000/?as=dana@example.com
//
// The installation must name this website among those that may show files
// (governate-install, "Websites that may show files"), for example
// https://portal.example.com. A page served from elsewhere cannot frame it.
//
// Three different things are at work:
//
//   - The API key says "this is the portal program". It shows nothing to
//     anyone by itself.
//   - Your own sign-in says who is looking. Here it is ?as=, so that the
//     example runs on its own; use your website's real sign-in.
//   - For each page, the installation decides whether that person may see
//     that file now: the owner or someone it is shared with, within the
//     file's dates and its number of opens. Each view counts as one open.
package main

import (
	"html/template"
	"log"
	"net/http"
	"os"

	"github.com/governate-security/sdk-go/client"
)

var page = template.Must(template.New("page").Parse(`<!doctype html>
<meta charset="utf-8">
<title>Board minutes</title>
<script src="{{.Address}}/embed.js"></script>
<h1>Board minutes</h1>
<p>Signed in as {{.Email}}.</p>
<governate-file {{if .Ticket}}ticket="{{.Ticket}}"{{end}} style="width: 100%; height: 640px">
  <p>You do not have access to this document. {{.Why}}</p>
</governate-file>
`))

func main() {
	address, key, file := os.Getenv("GOVERNATE_ADDRESS"), os.Getenv("GOVERNATE_KEY"), os.Getenv("GOVERNATE_FILE")
	if address == "" || key == "" || file == "" {
		log.Fatal("set GOVERNATE_ADDRESS, GOVERNATE_KEY and GOVERNATE_FILE")
	}
	gv, err := client.New(address, key)
	if err != nil {
		log.Fatal(err)
	}
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		email := signedInAs(r)
		data := struct{ Address, Email, Ticket, Why string }{Address: gv.Address(), Email: email}
		// A fresh ticket for each page view: it works once, within a minute.
		ticket, err := gv.ViewTicket(r.Context(), file, email)
		switch {
		case err == nil:
			data.Ticket = ticket
		case client.StatusOf(err) == http.StatusForbidden:
			data.Why = err.Error() // not shared with them, past its dates, or out of opens
		default:
			http.Error(w, "the document service is unavailable", http.StatusBadGateway)
			log.Print(err)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		page.Execute(w, data)
	})
	log.Print("listening on http://localhost:8000")
	log.Fatal(http.ListenAndServe("localhost:8000", nil))
}

// signedInAs stands in for your website's own sign-in.
func signedInAs(r *http.Request) string {
	if email := r.URL.Query().Get("as"); email != "" {
		return email
	}
	return "nobody@example.com"
}
