// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

package token

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

var secret = []byte(strings.Repeat("k", 32))

func TestCovers(t *testing.T) {
	cases := []struct {
		p, c string
		want bool
	}{
		{"files:/Notes", "files:/Notes/acme.md", true},
		{"files:/Notes", "files:/NotesX", false},
		{"files:/Notes/", "files:/Notes/a/b", true},
		{"files:", "files:/anything", true},
		{"files:/Notes", "mail:/Notes/x", false},
		{"mail:inbox", "mail:inbox", true},
	}
	for _, c := range cases {
		if got := Covers(c.p, c.c); got != c.want {
			t.Errorf("Covers(%q,%q)=%v", c.p, c.c, got)
		}
	}
}

func TestMintVerifyAndTamper(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	g := New("task_1", []Scope{NewScope("mail:inbox", []string{"read", "list"}, false, nil)}, time.Hour, now, "dana")
	tok, err := Mint(g, secret)
	if err != nil {
		t.Fatal(err)
	}
	v := Verifier{Secret: secret, Now: func() time.Time { return now }}
	got, err := v.Verify(tok)
	if err != nil || got.TaskID != "task_1" || got.User != "dana" {
		t.Fatalf("verify: %v %+v", err, got)
	}

	// Flip one character of the body: signature must fail.
	body := []byte(tok)
	body[10] ^= 1
	if _, err := v.Verify(string(body)); err == nil {
		t.Fatal("tampered token verified")
	}
	// Wrong secret.
	if _, err := (Verifier{Secret: []byte(strings.Repeat("x", 32)), Now: v.Now}).Verify(tok); err == nil {
		t.Fatal("token verified with the wrong secret")
	}
	// Expired.
	late := Verifier{Secret: secret, Now: func() time.Time { return now.Add(2 * time.Hour) }}
	if _, err := late.Verify(tok); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired token: %v", err)
	}
	// Revoked.
	rv := Verifier{Secret: secret, Now: v.Now, IsRevoked: func(id string) bool { return id == g.TokenID }}
	if _, err := rv.Verify(tok); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("revoked token: %v", err)
	}
	if _, err := Mint(g, []byte("short")); err == nil {
		t.Fatal("short secret accepted")
	}
}

func TestConstraintsAndFindScope(t *testing.T) {
	g := Grant{Scopes: []Scope{
		NewScope("mail:send", []string{"send"}, true, map[string][]string{"to": {"dana@yourco.example"}}),
		NewScope("files:/Notes", []string{"read"}, false, nil),
	}}
	if _, err := g.FindScope("mail:send", "send", map[string]any{"to": "dana@yourco.example"}); err != nil {
		t.Fatal(err)
	}
	_, err := g.FindScope("mail:send", "send", map[string]any{"to": []any{"dana@yourco.example", "x@evil.example"}})
	if err == nil || !strings.Contains(err.Error(), "may only use to") {
		t.Fatalf("constraint: %v", err)
	}
	_, err = g.FindScope("files:/Legal/contracts.md", "read", nil)
	if err == nil || !strings.Contains(err.Error(), "no grant to read files:/Legal/contracts.md") {
		t.Fatalf("no grant: %v", err)
	}
}

// A fixed value is compared with the text a value has in the log, and a value
// that has no such text never matches.
func TestConstraintsOnValuesThatAreNotText(t *testing.T) {
	check := func(v any, allowed ...string) bool {
		return NewScope("db:table", []string{"write"}, false, map[string][]string{"n": allowed}).
			Check("db:table", "write", map[string]any{"n": v}) == nil
	}
	for name, ok := range map[string]bool{
		"a number":                   check(1000000.0, "1000000"),
		"a number from a log":        check(json.Number("1.50"), "1.50"),
		"true":                       check(true, "true"),
		"a list":                     check([]any{"a", 2.0}, "a", "2"),
		"not another form":           !check(1000000.0, "1e+06"),
		"not null in a list":         !check([]any{"a", nil}, "a", "null", "<nil>"),
		"not an object":              !check(map[string]any{"a": 1}, `{"a":1}`, "map[a:1]"),
		"not a list in a list":       !check([]any{[]any{"a"}}, "a", `["a"]`, "[a]"),
		"not an empty list":          !check([]any{}, "", "[]"),
		"not null":                   !check(nil, "", "null", "<nil>"),
		"the empty text is a value":  check("", ""),
		"not one of two in the list": !check([]any{"a", "b"}, "a"),
	} {
		if !ok {
			t.Errorf("%s: wrong answer", name)
		}
	}
}

func TestPreferNoApproval(t *testing.T) {
	g := Grant{Scopes: []Scope{
		NewScope("files:/Briefs", []string{"write"}, true, nil),
		NewScope("files:/Briefs", []string{"write"}, false, nil),
	}}
	s, err := g.FindScope("files:/Briefs/a.md", "write", nil)
	if err != nil || s.Approval {
		t.Fatalf("got %+v %v", s, err)
	}
}

func TestAttenuate(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	parent := New("task_1", []Scope{
		NewScope("files:/Notes", []string{"read", "write"}, false, nil),
		NewScope("mail:send", []string{"send"}, true, map[string][]string{"to": {"a@x.example", "b@x.example"}}),
	}, time.Hour, now, "dana")

	child, err := Attenuate(parent, []Scope{NewScope("files:/Notes/acme.md", []string{"read"}, false, nil)}, time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}
	if child.ExpiresAt != now.Add(time.Minute).Unix() || child.Lineage[0] != parent.TokenID || child.User != "dana" {
		t.Fatalf("child %+v", child)
	}
	bad := [][]Scope{
		{NewScope("files:/", []string{"read"}, false, nil)},                                            // wider resource
		{NewScope("files:/Notes", []string{"delete"}, false, nil)},                                     // new verb
		{NewScope("mail:send", []string{"send"}, false, map[string][]string{"to": {"a@x.example"}})},   // drops approval
		{NewScope("mail:send", []string{"send"}, true, nil)},                                           // drops constraint
		{NewScope("mail:send", []string{"send"}, true, map[string][]string{"to": {"c@evil.example"}})}, // new recipient
		// Fixes an argument the parent left open, next to one the parent fixed.
		// Under the parent a cc is refused outright; this would let one through.
		{NewScope("mail:send", []string{"send"}, true, map[string][]string{"to": {"a@x.example"}, "cc": {"c@evil.example"}})},
	}
	for i, scopes := range bad {
		if _, err := Attenuate(parent, scopes, 0, now); err == nil {
			t.Errorf("case %d: widened grant accepted", i)
		}
	}

	// Where the parent fixed nothing, a child may fix something, and may narrow what the parent fixed.
	good := [][]Scope{
		{NewScope("files:/Notes", []string{"write"}, false, map[string][]string{"path": {"/Notes/acme.md"}})},
		{NewScope("mail:send", []string{"send"}, true, map[string][]string{"to": {"a@x.example"}})},
	}
	for i, scopes := range good {
		if _, err := Attenuate(parent, scopes, 0, now); err != nil {
			t.Errorf("case %d: a narrower grant was refused: %v", i, err)
		}
	}

	// Revoking the parent revokes the child.
	tok, _ := Mint(child, secret)
	v := Verifier{Secret: secret, Now: func() time.Time { return now }, IsRevoked: func(id string) bool { return id == parent.TokenID }}
	if _, err := v.Verify(tok); err == nil {
		t.Fatal("child survived parent revocation")
	}
}

// A token is accepted in exactly one spelling. A base64 decoder skips line
// breaks, so a verifier that decodes before it compares takes many.
func TestATokenHasOneSpelling(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	g := New("task_1", []Scope{NewScope("mail:inbox", []string{"read"}, false, nil)}, time.Hour, now, "dana")
	tok, err := Mint(g, secret)
	if err != nil {
		t.Fatal(err)
	}
	v := Verifier{Secret: secret, Now: func() time.Time { return now }}
	if _, err := v.Verify(tok); err != nil {
		t.Fatalf("the minted token was rejected: %v", err)
	}
	dot := strings.LastIndexByte(tok, '.')
	for name, other := range map[string]string{
		"a line break in the signature":      tok[:dot+9] + "\n" + tok[dot+9:],
		"a carriage return in the signature": tok[:dot+9] + "\r" + tok[dot+9:],
		"a line break after the signature":   tok + "\n",
		"a line break before the signature":  tok[:dot+1] + "\n" + tok[dot+1:],
		"a line break in the grant":          tok[:10] + "\n" + tok[10:],
		"padding on the signature":           tok + "=",
		"a space after the signature":        tok + " ",
		"a second signature":                 tok + tok[dot:],
	} {
		if _, err := v.Verify(other); err == nil {
			t.Errorf("%s: a second spelling of the token was accepted", name)
		}
	}
}

func TestValidResource(t *testing.T) {
	good := []string{"mail:inbox", "files:/Notes/acme.md", "files:", "calendar:event/evt_1", "docs:leases/a b.pdf", "web:example.com/path"}
	bad := []string{"", "nocolon", ":x", "Files:/x", "files:/Notes/../Legal/x", "files:/a/./b", "files:/a//b", "files:/a\\b", "files:/a\nb", "9x:/a"}
	for _, r := range good {
		if err := ValidResource(r); err != nil {
			t.Errorf("%q rejected: %v", r, err)
		}
	}
	for _, r := range bad {
		if err := ValidResource(r); err == nil {
			t.Errorf("%q accepted", r)
		}
	}
}

func FuzzVerify(f *testing.F) {
	now := time.Unix(1_800_000_000, 0)
	// A fixed token id keeps the token identical across fuzz worker processes.
	g := Grant{TokenID: "00112233445566778899aabbccddeeff", TaskID: "task_1", User: "dana",
		Scopes: []Scope{NewScope("mail:inbox", []string{"read"}, false, nil)}, ExpiresAt: now.Add(time.Hour).Unix()}
	tok, _ := Mint(g, secret)
	f.Add(tok)
	f.Add("tc1.e30.AAAA")
	f.Add("")
	v := Verifier{Secret: secret, Now: func() time.Time { return now }}
	f.Fuzz(func(t *testing.T, s string) {
		got, err := v.Verify(s)
		if err == nil && s != tok {
			t.Fatalf("a token other than the minted one verified: %q -> %+v", s, got)
		}
	})
}
