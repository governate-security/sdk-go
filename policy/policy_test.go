// Copyright 2026 Governate
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// A new file can be read by the people it is shared with and nothing more,
// with no limit on how often or for how long.
func TestDefaultAllowsReadingOnly(t *testing.T) {
	p := Default()
	if p.DownloadOriginal || p.Edit || p.CopyPaste || p.Print || p.ScreenCapture || p.Share {
		t.Fatalf("default policy allows something beyond reading: %+v", p)
	}
	if !p.ScreenWatermark || !p.PrintWatermark {
		t.Fatal("default policy has a watermark off")
	}
	if p.AccessCount != 0 || p.AccessFrom != nil || p.AccessUntil != nil || len(p.AllowedDomains) != 0 {
		t.Fatal("default policy is not unlimited in count and time")
	}
}

func TestNormalize(t *testing.T) {
	early, late := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)
	good := Policy{AccessCount: 3, AccessFrom: &early, AccessUntil: &late, AllowedDomains: []string{" Example.COM ", "*.partner.example"}, Message: "  For the board only.  "}
	if err := good.Normalize(); err != nil {
		t.Fatal(err)
	}
	if good.AllowedDomains[0] != "example.com" || good.Message != "For the board only." {
		t.Fatalf("not tidied: %+v", good)
	}

	bad := map[string]Policy{
		"negative opens":   {AccessCount: -1},
		"huge opens":       {AccessCount: maxAccessCount + 1},
		"window backwards": {AccessFrom: &late, AccessUntil: &early},
		"window empty":     {AccessFrom: &early, AccessUntil: &early},
		"not a domain":     {AllowedDomains: []string{"not a domain"}},
		"email as domain":  {AllowedDomains: []string{"a@example.com"}},
		"bare wildcard":    {AllowedDomains: []string{"*"}},
		"inner wildcard":   {AllowedDomains: []string{"a.*.example.com"}},
		"single label":     {AllowedDomains: []string{"localhost"}},
		"long message":     {Message: strings.Repeat("x", maxMessageSize+1)},
		"control chars":    {Message: "hello\x07"},
		"too many domains": {AllowedDomains: make([]string, maxDomains+1)},
	}
	for name, p := range bad {
		if err := p.Normalize(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestOpenAt(t *testing.T) {
	from, until := time.Date(2027, 1, 10, 0, 0, 0, 0, time.UTC), time.Date(2027, 1, 20, 0, 0, 0, 0, time.UTC)
	p := Policy{AccessFrom: &from, AccessUntil: &until}
	cases := []struct {
		at   time.Time
		want error
	}{
		{from.Add(-time.Second), ErrNotYet},
		{from, nil},
		{until.Add(-time.Second), nil},
		{until, ErrEnded},
	}
	for _, c := range cases {
		if got := p.OpenAt(c.at); !errors.Is(got, c.want) {
			t.Errorf("at %v: got %v, want %v", c.at, got, c.want)
		}
	}
	if err := (Policy{}).OpenAt(from); err != nil {
		t.Errorf("no window: %v", err)
	}
}

func TestAllowsRecipient(t *testing.T) {
	open := Policy{}
	if !open.AllowsRecipient("anyone@anywhere.example") {
		t.Error("no domains set should allow anyone")
	}
	p := Policy{AllowedDomains: []string{"example.com", "*.partner.example"}}
	allowed := []string{"a@example.com", "A@Example.COM", "b@partner.example", "c@legal.partner.example"}
	refused := []string{"a@other.com", "a@sub.example.com", "a@notexample.com", "a@evilpartner.example", "no-at-sign", "a@example.com.evil.org"}
	for _, e := range allowed {
		if !p.AllowsRecipient(e) {
			t.Errorf("%s refused", e)
		}
	}
	for _, e := range refused {
		if p.AllowsRecipient(e) {
			t.Errorf("%s allowed", e)
		}
	}
}

// The JSON names are the API; they must not drift.
func TestJSONShape(t *testing.T) {
	raw, _ := json.Marshal(Default())
	want := `{"download_original":false,"edit":false,"copy_paste":false,"print":false,"screen_capture":false,"share":false,` +
		`"screen_watermark":true,"print_watermark":true,"access_count":0}`
	if string(raw) != want {
		t.Fatalf("got  %s\nwant %s", raw, want)
	}
	// Unlimited time is the absence of the dates, and limits round-trip.
	until := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	raw, _ = json.Marshal(Policy{AccessCount: 3, AccessUntil: &until})
	var back Policy
	if err := json.Unmarshal(raw, &back); err != nil || back.AccessCount != 3 || back.AccessFrom != nil || !back.AccessUntil.Equal(until) {
		t.Fatalf("round trip: %s -> %+v (%v)", raw, back, err)
	}
}
