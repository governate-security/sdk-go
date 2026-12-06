// Copyright 2026 Governate
// SPDX-License-Identifier: Apache-2.0

// Package client talks to a Governate installation: signing in, protecting
// files, opening them, sharing and revoking.
//
// File content is encrypted and decrypted on the caller's machine. Only the
// file's header and its wrapped key are exchanged with the installation.
package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/governate-security/sdk-go/device"
	"github.com/governate-security/sdk-go/gvf"
	"github.com/governate-security/sdk-go/keywrap"
	"github.com/governate-security/sdk-go/policy"
	"github.com/governate-security/sdk-go/sign"
)

// Error is a refusal from the installation.
type Error struct {
	Status  int
	Message string
}

func (e *Error) Error() string { return e.Message }

// StatusOf returns the HTTP status of a refusal, or 0 for any other error.
func StatusOf(err error) int {
	var e *Error
	if errors.As(err, &e) {
		return e.Status
	}
	return 0
}

// Deployment describes an installation. All of it is public.
type Deployment struct {
	ID         string
	Origin     string
	KeyID      string
	SigningKey []byte // ML-DSA-87 public key
	WrapKey    *keywrap.PublicKey
}

// Client is safe for concurrent use, so many files can be protected or
// opened at once.
type Client struct {
	base  string
	token string
	http  *http.Client

	once   sync.Once
	dep    *Deployment
	depErr error
	device *device.Device // receives released file keys; nil for keys made per request

	mu      sync.Mutex
	program string // the program the key belongs to, once asked
}

// New returns a client for the installation at address, which must be its
// exact public address, for example https://docs.example.com. token may be
// empty for calls that need no sign-in.
func New(address, token string) (*Client, error) {
	address = strings.TrimRight(address, "/")
	if err := gvf.ValidateOrigin(address); err != nil {
		return nil, err
	}
	return &Client{base: address, token: token, http: &http.Client{Timeout: 60 * time.Second}}, nil
}

// SetHTTPClient replaces the HTTP client, for custom certificate authorities
// or proxies.
func (c *Client) SetHTTPClient(h *http.Client) { c.http = h }

// Token returns the sign-in token, to be stored and passed to New later.
func (c *Client) Token() string { return c.token }

// Address returns the installation's address.
func (c *Client) Address() string { return c.base }

// Login signs in and returns a client holding a token valid for thirty days.
func Login(ctx context.Context, address, email, password string) (*Client, error) {
	c, err := New(address, "")
	if err != nil {
		return nil, err
	}
	var out struct {
		Token string `json:"token"`
	}
	err = c.Do(ctx, http.MethodPost, "/api/v1/login", map[string]string{"email": email, "password": password, "client": "cli"}, &out)
	if err != nil {
		return nil, err
	}
	c.token = out.Token
	return c, nil
}

// Do sends one API request. in and out may be nil. It is exported for the
// administration calls this package has no dedicated method for.
func (c *Client) Do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	var sent []byte
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		sent, body = b, bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
		if err := c.signRequest(req, sent, false); err != nil {
			return err
		}
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach %s: %w", c.base, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		if e.Error == "" {
			e.Error = resp.Status
		}
		return &Error{Status: resp.StatusCode, Message: e.Error}
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

// Deployment fetches the installation's public details once and caches them.
func (c *Client) Deployment(ctx context.Context) (*Deployment, error) {
	c.once.Do(func() {
		var raw struct {
			ID         string `json:"deployment_id"`
			Origin     string `json:"origin"`
			KeyID      string `json:"key_id"`
			SigningKey string `json:"signing_key"`
			WrapKey    string `json:"wrap_key"`
		}
		if c.depErr = c.Do(ctx, http.MethodGet, "/api/v1/deployment", nil, &raw); c.depErr != nil {
			return
		}
		// Files carry the installation's address. If the installation
		// believes its address is something other than what we were given,
		// files protected now would point somewhere else.
		if raw.Origin != c.base {
			c.depErr = fmt.Errorf("the installation at %s says its public address is %s; use that address", c.base, raw.Origin)
			return
		}
		signKey, err1 := base64.StdEncoding.DecodeString(raw.SigningKey)
		wrapBytes, err2 := base64.StdEncoding.DecodeString(raw.WrapKey)
		if err1 != nil || err2 != nil || len(signKey) != sign.PublicKeySize {
			c.depErr = errors.New("the installation returned malformed keys")
			return
		}
		wrap, err := keywrap.ParsePublicKey(wrapBytes)
		if err != nil {
			c.depErr = err
			return
		}
		c.dep = &Deployment{ID: raw.ID, Origin: raw.Origin, KeyID: raw.KeyID, SigningKey: signKey, WrapKey: wrap}
	})
	return c.dep, c.depErr
}

// Protect encrypts src into dst as a .gvf and registers it with the
// installation under the signed-in user. It returns the new file's ID. The
// file starts with the organisation's default policy.
func (c *Client) Protect(ctx context.Context, dst io.Writer, src io.Reader) (string, error) {
	return c.ProtectWithPolicy(ctx, dst, src, "")
}

// ProtectWithPolicy is Protect with the organisation's policy to start the
// file with, named by its ID or its name. Empty means the default. The
// policy's permissions are copied onto the file; changing the policy later
// does not change the file.
func (c *Client) ProtectWithPolicy(ctx context.Context, dst io.Writer, src io.Reader, policyName string) (string, error) {
	dep, err := c.Deployment(ctx)
	if err != nil {
		return "", err
	}
	fileKey := make([]byte, keywrap.FileKeySize)
	rand.Read(fileKey)
	header := gvf.Header{FileID: gvf.NewFileID(), Origin: dep.Origin, DeploymentID: dep.ID, KeyID: dep.KeyID}

	// The installation signs the header only after it has stored the key,
	// so a file that exists always has a key behind it.
	register := func(message []byte) ([]byte, error) {
		wrapped, err := keywrap.Wrap(dep.WrapKey, fileKey, keywrap.Context{FileID: header.FileID, Purpose: keywrap.ToDeployment})
		if err != nil {
			return nil, err
		}
		var out struct {
			Signature string `json:"signature"`
		}
		body := map[string]string{
			"sign_message": base64.StdEncoding.EncodeToString(message),
			"wrapped_key":  base64.StdEncoding.EncodeToString(wrapped),
		}
		if policyName != "" {
			body["policy"] = policyName
		}
		err = c.Do(ctx, http.MethodPost, "/api/v1/files", body, &out)
		if err != nil {
			return nil, err
		}
		sig, err := base64.StdEncoding.DecodeString(out.Signature)
		if err != nil || !sign.Verify(dep.SigningKey, gvf.SigContext, message, sig) {
			return nil, errors.New("the installation returned an invalid signature")
		}
		return sig, nil
	}
	if err := gvf.Encrypt(dst, src, header, fileKey, register); err != nil {
		return "", err
	}
	return header.FileID, nil
}

// NamedPolicy is one of the organisation's policies: permissions to start a
// file with.
type NamedPolicy struct {
	ID          string        `json:"id"`
	Name        string        `json:"name"`
	Description string        `json:"description"`
	Rules       policy.Policy `json:"rules"`
}

// Policies returns the organisation's policies and the ID of the default
// one, which is empty if there is none.
func (c *Client) Policies(ctx context.Context) ([]NamedPolicy, string, error) {
	var out struct {
		Policies []NamedPolicy `json:"policies"`
		Default  string        `json:"default"`
	}
	if err := c.Do(ctx, http.MethodGet, "/api/v1/policies", nil, &out); err != nil {
		return nil, "", err
	}
	return out.Policies, out.Default, nil
}

// Open decrypts the .gvf in src into dst, if the installation releases its
// key to the signed-in user. Discard whatever was written to dst unless Open
// returns nil.
func (c *Client) Open(ctx context.Context, dst io.Writer, src io.Reader) (gvf.Header, error) {
	file, err := gvf.Open(src)
	if err != nil {
		return gvf.Header{}, err
	}
	h := file.Header
	if h.Origin != c.base {
		return h, fmt.Errorf("this file belongs to the installation at %s, not %s", h.Origin, c.base)
	}
	dep, err := c.Deployment(ctx)
	if err != nil {
		return h, err
	}
	if err := file.Verify(dep.SigningKey); err != nil {
		return h, err
	}
	// With a registered device the key comes wrapped to the device's own
	// key. Without one, a fresh key pair per request: the released key is
	// useless to anyone who records the exchange.
	var recipient *keywrap.PrivateKey
	body := map[string]string{}
	if c.device != nil && c.device.ID != "" {
		body["device_id"] = c.device.ID
	} else {
		if recipient, err = keywrap.GenerateKey(); err != nil {
			return h, err
		}
		body["recipient_key"] = base64.StdEncoding.EncodeToString(recipient.Public().Bytes())
	}
	var out struct {
		WrappedKey string `json:"wrapped_key"`
	}
	err = c.Do(ctx, http.MethodPost, "/api/v1/files/"+h.FileID+"/key", body, &out)
	if err != nil {
		if body["device_id"] != "" && (StatusOf(err) == http.StatusBadRequest || StatusOf(err) == http.StatusForbidden) && isDeviceRefusal(err) {
			return h, fmt.Errorf("%w: %v", ErrDeviceNotRegistered, err)
		}
		return h, err
	}
	wrapped, err := base64.StdEncoding.DecodeString(out.WrappedKey)
	if err != nil {
		return h, errors.New("the installation returned a malformed key")
	}
	var fileKey []byte
	if recipient == nil {
		fileKey, err = c.device.OpenFileKey(h.FileID, wrapped)
	} else {
		fileKey, err = keywrap.Unwrap(recipient, wrapped, keywrap.Context{FileID: h.FileID, Purpose: keywrap.ToRecipient})
	}
	if err != nil {
		return h, err
	}
	return h, file.Decrypt(dst, fileKey)
}

// ViewTicket asks for a ticket that shows a file, in a page of the
// program's own, to one person, named by email address on the program's
// word: its owner or someone it is shared with. Only for a program an
// administrator lets say who is looking; a program whose people sign in
// through the installation uses TicketFor. The
// installation checks the file's permissions for that person, and the view
// counts as their opening it. Hand the ticket to the page's <governate-file>
// element; it works once, within a minute, so ask for one each time the page
// is drawn. It is refused (403) when the person may not see the file now.
// The key needs the right to show files.
func (c *Client) ViewTicket(ctx context.Context, fileID, email string) (string, error) {
	var out struct {
		Ticket string `json:"ticket"`
	}
	if err := c.Do(ctx, http.MethodPost, "/api/v1/files/"+fileID+"/tickets", map[string]string{"email": email}, &out); err != nil {
		return "", err
	}
	return out.Ticket, nil
}

// Share lets the person with this email address read a file. What else they
// may do with it (download the original, edit, print and so on) is set by the
// file's policy, not here.
func (c *Client) Share(ctx context.Context, fileID, email string) error {
	return c.Do(ctx, http.MethodPut, "/api/v1/files/"+fileID+"/grants", map[string]string{"email": email}, nil)
}

// Unshare withdraws one person's access.
func (c *Client) Unshare(ctx context.Context, fileID, email string) error {
	return c.Do(ctx, http.MethodDelete, "/api/v1/files/"+fileID+"/grants", map[string]string{"email": email}, nil)
}

// Revoke stops everyone, the owner included, from opening a file.
func (c *Client) Revoke(ctx context.Context, fileID string) error {
	return c.Do(ctx, http.MethodPost, "/api/v1/files/"+fileID+"/revoke", map[string]string{}, nil)
}

// Upload stores a protected file with the installation so that people it is
// shared with can view it in a browser. src is the .gvf, which is ciphertext;
// name is the original file's name, which the viewer needs to know its type.
func (c *Client) Upload(ctx context.Context, fileID, name string, src io.Reader) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.base+"/api/v1/files/"+fileID+"/content?name="+url.QueryEscape(name), src)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Authorization", "Bearer "+c.token)
	// The upload is streamed, so its body is not covered; the content is
	// checked against the file's key when it arrives.
	if err := c.signRequest(req, nil, true); err != nil {
		return err
	}
	// Large files take as long as they take; ctx is the only limit.
	uploader := *c.http
	uploader.Timeout = 0
	resp, err := uploader.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach %s: %w", c.base, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = json.Unmarshal(raw, &e)
		if e.Error == "" {
			e.Error = resp.Status
		}
		return &Error{Status: resp.StatusCode, Message: e.Error}
	}
	return nil
}

// Policy returns a file's policy and how many times each person has opened
// the file. Only the owner or an administrator may ask.
func (c *Client) Policy(ctx context.Context, fileID string) (policy.Policy, map[string]int, error) {
	var out struct {
		Policy policy.Policy  `json:"policy"`
		Opens  map[string]int `json:"opens"`
	}
	err := c.Do(ctx, http.MethodGet, "/api/v1/files/"+fileID+"/policy", nil, &out)
	return out.Policy, out.Opens, err
}

// SetPolicy replaces a file's policy. It applies to sessions started from
// then on.
func (c *Client) SetPolicy(ctx context.Context, fileID string, p policy.Policy) error {
	return c.Do(ctx, http.MethodPut, "/api/v1/files/"+fileID+"/policy", p, nil)
}

// TransferOwnership hands a file to another member of the installation. The
// new owner gets every right over it; the previous owner keeps read access,
// like anyone the file is shared with.
func (c *Client) TransferOwnership(ctx context.Context, fileID, email string) error {
	return c.Do(ctx, http.MethodPost, "/api/v1/files/"+fileID+"/owner", map[string]string{"email": email}, nil)
}

// isDeviceRefusal tells a refusal about the device from one about the file.
func isDeviceRefusal(err error) bool {
	var e *Error
	return errors.As(err, &e) && strings.Contains(e.Message, "device")
}
