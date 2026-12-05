// Copyright 2026 Governate
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/governate-security/sdk-go/device"
)

// RegisterDevice registers d with the installation for the signed-in person
// or program, proving it holds d's signing key, sets d.ID, and uses d from
// then on. A device registered before is told its own ID again.
func (c *Client) RegisterDevice(ctx context.Context, d *device.Device) error {
	// A device registered before signs from the first request on: this
	// sign-in may already be tied to it.
	if d.ID != "" {
		c.device = d
	}
	var ch struct {
		Challenge string `json:"challenge"`
	}
	if err := c.Do(ctx, http.MethodPost, "/api/v1/devices/challenge", map[string]any{}, &ch); err != nil {
		return err
	}
	sig, err := d.SignRegistration(ch.Challenge)
	if err != nil {
		return err
	}
	b64 := base64.StdEncoding.EncodeToString
	var out struct {
		ID string `json:"id"`
	}
	if err := c.Do(ctx, http.MethodPost, "/api/v1/devices", map[string]any{
		"name": d.Name, "kind": d.Kind, "kem_public": b64(d.KEMPublic()), "sign_public": b64(d.SignPublic()),
		"challenge": ch.Challenge, "signature": b64(sig),
	}, &out); err != nil {
		return err
	}
	if out.ID == "" {
		return errors.New("the installation did not give the device an ID")
	}
	d.ID = out.ID
	c.device = d
	return c.BindDevice(ctx)
}

// BindDevice ties the client's sign-in to the device in use, which proves
// itself by signing a fresh challenge. An installation that releases files
// only to approved devices then knows this sign-in by its device.
// RegisterDevice does this itself.
func (c *Client) BindDevice(ctx context.Context) error {
	if c.device == nil || c.device.ID == "" {
		return errors.New("this client has no registered device")
	}
	var ch struct {
		Challenge string `json:"challenge"`
	}
	if err := c.Do(ctx, http.MethodPost, "/api/v1/devices/challenge", map[string]any{}, &ch); err != nil {
		return err
	}
	sig, err := c.device.SignBind(ch.Challenge)
	if err != nil {
		return err
	}
	return c.Do(ctx, http.MethodPost, "/api/v1/devices/"+c.device.ID+"/bind", map[string]any{
		"challenge": ch.Challenge, "signature": base64.StdEncoding.EncodeToString(sig),
	}, nil)
}

// UseDevice makes the client receive file keys with d, which must have been
// registered. Without a device, each key request makes keys for that one
// request.
func (c *Client) UseDevice(d *device.Device) { c.device = d }

// Device is the device in use, or nil.
func (c *Client) Device() *device.Device { return c.device }

// ErrDeviceNotRegistered means the installation no longer knows the device
// in use, or it was removed: register a new one.
var ErrDeviceNotRegistered = errors.New("this device is not registered with the installation, or was removed from the account")

// DeviceInfo is a device as the installation lists it.
type DeviceInfo struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	KindName    string `json:"kind_name"`
	Fingerprint string `json:"fingerprint"`
	SignPublic  []byte `json:"sign_public"`
	LastSeen    string `json:"last_seen"`
	Approved    bool   `json:"approved"`
	ApprovedBy  string `json:"approved_by"`
	Waiting     bool   `json:"waiting"`
	Revoked     bool   `json:"revoked"`
	Lapsed      bool   `json:"lapsed"`
}

// Devices lists the signed-in person's devices, newest first.
func (c *Client) Devices(ctx context.Context) ([]DeviceInfo, error) {
	var out struct {
		Devices []DeviceInfo `json:"devices"`
	}
	err := c.Do(ctx, http.MethodGet, "/api/v1/devices", nil, &out)
	return out.Devices, err
}

// ApproveDevice approves another device of the same person, which waits for
// approval, signing it with the device in use. The device in use must be
// approved itself.
func (c *Client) ApproveDevice(ctx context.Context, target DeviceInfo) error {
	if c.device == nil || c.device.ID == "" {
		return errors.New("this client has no registered device to approve with")
	}
	sig, err := c.device.SignApproval(target.ID, target.SignPublic)
	if err != nil {
		return err
	}
	return c.Do(ctx, http.MethodPost, "/api/v1/devices/"+target.ID+"/approve", map[string]any{
		"approver": c.device.ID, "signature": base64.StdEncoding.EncodeToString(sig),
	}, nil)
}

// signRequest signs a request with the device in use, so that the sign-in's
// token alone, without the device's key, is of no use. body is nil for a
// streamed upload, whose body the signature does not cover.
func (c *Client) signRequest(req *http.Request, body []byte, streamed bool) error {
	if c.device == nil || c.device.ID == "" {
		return nil
	}
	hash := device.UnsignedBody
	if !streamed {
		hash = device.BodyHash(body)
	}
	at := strconv.FormatInt(time.Now().UnixMilli(), 10)
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	nonce := hex.EncodeToString(raw)
	sig, err := c.device.SignRequest(req.Method, req.URL.RequestURI(), hash, at, nonce)
	if err != nil {
		return err
	}
	req.Header.Set(device.HeaderDevice, c.device.ID)
	req.Header.Set(device.HeaderTime, at)
	req.Header.Set(device.HeaderNonce, nonce)
	req.Header.Set(device.HeaderBody, hash)
	req.Header.Set(device.HeaderSignature, base64.StdEncoding.EncodeToString(sig))
	return nil
}
