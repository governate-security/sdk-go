// Copyright 2026 Governate
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"
)

// Person is someone who signed in to your website through the
// installation. Keep Token on your server, in the person's session: it is
// the installation's own word on who they are, and asks for tickets that
// show them files (TicketFor). It lasts a working day.
type Person struct {
	Token   string    `json:"person"`
	Email   string    `json:"email"`
	Expires time.Time `json:"expires"`
}

// SignInURL is where to send a person to sign in to your website through
// the installation, like "Sign in with Google". redirectURI must be one of
// the program's sign-in return addresses, set under Programs; state is a
// value of your own that comes back unchanged, to check it is the same
// browser (a random value kept in a cookie). The person returns to
// redirectURI with ?code=...&state=..., or ?error=access_denied if they
// chose not to; pass the code to SignIn.
func (c *Client) SignInURL(ctx context.Context, redirectURI, state string) (string, error) {
	id, err := c.programID(ctx)
	if err != nil {
		return "", err
	}
	q := url.Values{"response_type": {"code"}, "client_id": {id}, "redirect_uri": {redirectURI}, "state": {state}}
	return c.base + "/oauth/authorize?" + q.Encode(), nil
}

// programID is the program the key belongs to: its sign-in client ID.
func (c *Client) programID(ctx context.Context) (string, error) {
	c.mu.Lock()
	id := c.program
	c.mu.Unlock()
	if id != "" {
		return id, nil
	}
	var me struct {
		ID   string `json:"id"`
		Kind string `json:"kind"`
	}
	if err := c.Do(ctx, http.MethodGet, "/api/v1/me", nil, &me); err != nil {
		return "", err
	}
	if me.Kind != "program" {
		return "", errors.New("governate: people sign in to a program's website, and this key is not a program's")
	}
	c.mu.Lock()
	c.program = me.ID
	c.mu.Unlock()
	return me.ID, nil
}

// SignIn exchanges the code a person came back with for who they are. The
// code works once, within a minute, with the same redirectURI. The key
// needs the right to sign people in and show them files.
func (c *Client) SignIn(ctx context.Context, code, redirectURI string) (Person, error) {
	var p Person
	err := c.Do(ctx, http.MethodPost, "/api/v1/signin/token", map[string]string{"code": code, "redirect_uri": redirectURI}, &p)
	return p, err
}

// SignOut ends a person's sign-in, when they sign out of your website.
func (c *Client) SignOut(ctx context.Context, personToken string) error {
	return c.Do(ctx, http.MethodPost, "/api/v1/signin/end", map[string]string{"person": personToken}, nil)
}

// TicketFor asks for a one-time ticket that shows a file, in a page of your
// own, to the person who signed in (Person.Token). The installation checks
// the file's permissions for them, and the view counts as their opening
// it. It is refused with 401 when their sign-in has ended (sign them in
// again) and 403 when they may not see the file now.
func (c *Client) TicketFor(ctx context.Context, fileID, personToken string) (string, error) {
	var out struct {
		Ticket string `json:"ticket"`
	}
	if err := c.Do(ctx, http.MethodPost, "/api/v1/files/"+fileID+"/tickets", map[string]string{"person": personToken}, &out); err != nil {
		return "", err
	}
	return out.Ticket, nil
}
