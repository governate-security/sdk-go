// Copyright 2026 Governate
// SPDX-License-Identifier: Apache-2.0

// Package policy defines what the people a protected file is shared with may
// do with it. The owner sets a file's permissions; the installation enforces
// them every time the file is opened.
//
// Viewing is not a permission: anyone a file is shared with can read it.
// Everything beyond reading is off until the owner allows it.
package policy

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// Policy holds a file's permissions. They apply to everyone the file is
// shared with. The owner is not bound by them.
type Policy struct {
	// DownloadOriginal lets recipients obtain the original, unprotected
	// file: by downloading it from the viewer, or by decrypting the
	// protected file with the command-line tool.
	DownloadOriginal bool `json:"download_original"`
	// Edit lets recipients change the document; changes are saved back,
	// encrypted, for everyone.
	Edit bool `json:"edit"`
	// CopyPaste lets recipients copy text out of the document.
	CopyPaste bool `json:"copy_paste"`
	// Print lets recipients print from the viewer.
	Print bool `json:"print"`
	// ScreenCapture false hides the document whenever the viewer's window is
	// not in front. That discourages screenshots; a browser cannot prevent
	// them.
	ScreenCapture bool `json:"screen_capture"`
	// Share lets recipients share the file with further people.
	Share bool `json:"share"`
	// ScreenWatermark draws the viewer's email address and the time across
	// every page, on the server, so it cannot be removed in the browser.
	ScreenWatermark bool `json:"screen_watermark"`
	// PrintWatermark asks for the same mark on printed pages. It is recorded
	// with the file but the viewer does not yet apply it separately.
	PrintWatermark bool `json:"print_watermark"`
	// AccessCount is how many times each recipient may open the file.
	// Zero means unlimited.
	AccessCount int `json:"access_count"`
	// AccessFrom and AccessUntil bound when recipients may open the file.
	// Nil means unlimited on that side.
	AccessFrom  *time.Time `json:"access_from,omitempty"`
	AccessUntil *time.Time `json:"access_until,omitempty"`
	// AllowedDomains restricts who the file can be shared with, by email
	// domain. "*.example.com" also matches subdomains. Empty means anyone.
	AllowedDomains []string `json:"allowed_domains,omitempty"`
	// Message is shown to recipients when they open the file.
	Message string `json:"message,omitempty"`
}

// Default is what a file has until its owner changes it: recipients can read
// it, watermarked, as often and for as long as they like, and nothing more.
func Default() Policy {
	return Policy{ScreenWatermark: true, PrintWatermark: true}
}

const (
	maxAccessCount = 1_000_000
	maxMessageSize = 500
	maxDomains     = 50
)

var domainPattern = regexp.MustCompile(`^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

// Normalize tidies a policy received from a client and reports the first
// problem with it.
func (p *Policy) Normalize() error {
	if p.AccessCount < 0 || p.AccessCount > maxAccessCount {
		return fmt.Errorf("access_count must be between 0 (unlimited) and %d", maxAccessCount)
	}
	if p.AccessFrom != nil && p.AccessUntil != nil && !p.AccessUntil.After(*p.AccessFrom) {
		return errors.New("access_until must be later than access_from")
	}
	if len(p.AllowedDomains) > maxDomains {
		return fmt.Errorf("at most %d allowed domains", maxDomains)
	}
	for i, d := range p.AllowedDomains {
		d = strings.ToLower(strings.TrimSpace(d))
		if !domainPattern.MatchString(d) {
			return fmt.Errorf("%q is not a domain name", p.AllowedDomains[i])
		}
		p.AllowedDomains[i] = d
	}
	p.Message = strings.TrimSpace(p.Message)
	if len(p.Message) > maxMessageSize {
		return fmt.Errorf("message must be at most %d characters", maxMessageSize)
	}
	for _, r := range p.Message {
		if unicode.IsControl(r) && r != '\n' {
			return errors.New("message contains control characters")
		}
	}
	return nil
}

// ErrNotYet and ErrEnded say why a file cannot be opened at a given time.
var (
	ErrNotYet = errors.New("this file cannot be opened yet")
	ErrEnded  = errors.New("the time allowed for opening this file has ended")
)

// OpenAt reports whether recipients may open the file at now.
func (p Policy) OpenAt(now time.Time) error {
	if p.AccessFrom != nil && now.Before(*p.AccessFrom) {
		return ErrNotYet
	}
	if p.AccessUntil != nil && !now.Before(*p.AccessUntil) {
		return ErrEnded
	}
	return nil
}

// AllowsRecipient reports whether the file may be shared with this address.
func (p Policy) AllowsRecipient(email string) bool {
	if len(p.AllowedDomains) == 0 {
		return true
	}
	_, domain, ok := strings.Cut(strings.ToLower(email), "@")
	if !ok {
		return false
	}
	for _, d := range p.AllowedDomains {
		if suffix, wild := strings.CutPrefix(d, "*."); wild {
			if domain == suffix || strings.HasSuffix(domain, "."+suffix) {
				return true
			}
		} else if domain == d {
			return true
		}
	}
	return false
}
