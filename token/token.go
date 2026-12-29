// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

// Package token implements per-task capability tokens.
//
// A token says exactly what one task may do (resource, verbs and argument
// constraints), whether each kind of action needs a person's approval, and
// when it expires. Tokens are signed with HMAC-SHA256 by the broker, so an
// agent can carry one but cannot widen it. Child tokens for sub-agents can only
// narrow their parent (attenuation), and revoking a parent revokes every child.
//
// Wire format (version 1):  "tc1." + base64url(JSON grant) + "." + base64url(HMAC-SHA256)
// where the MAC covers everything before the last dot.
package token

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

const prefix = "tc1."

// Error is returned for any token that must not be honoured. Its message is
// safe to show to a person and to record in the log.
type Error struct{ Msg string }

func (e *Error) Error() string { return e.Msg }

func fail(format string, a ...any) error { return &Error{fmt.Sprintf(format, a...)} }

// Covers reports whether resource parent covers child:
// "files:/Notes" covers "files:/Notes/acme.md" but not "files:/NotesX".
// A kind with an empty path ("mail:") covers everything of that kind.
func Covers(parent, child string) bool {
	if parent == child {
		return true
	}
	pk, pp, _ := strings.Cut(parent, ":")
	ck, cp, _ := strings.Cut(child, ":")
	if pk != ck {
		return false
	}
	pp = strings.TrimRight(pp, "/")
	if pp == "" {
		return true
	}
	return strings.HasPrefix(cp, pp+"/")
}

// ValidResource reports whether r is a well-formed resource name: a lowercase
// kind, a colon, then a path with no empty, "." or ".." segments. Rejecting
// those here means a grant on "files:/Notes" can never be stretched to
// "files:/Notes/../Legal" by a tool that forgot to clean a path.
func ValidResource(r string) error {
	kind, path, ok := strings.Cut(r, ":")
	if !ok || kind == "" {
		return fail("resource %q must look like kind:path", r)
	}
	for i, c := range kind {
		switch {
		case c >= 'a' && c <= 'z':
		case i > 0 && (c >= '0' && c <= '9' || c == '_' || c == '-'):
		default:
			return fail("resource %q has a bad kind", r)
		}
	}
	for _, c := range path {
		if c < 0x20 || c == 0x7f || c == '\\' {
			return fail("resource %q contains a character that is not allowed", r)
		}
	}
	segs := strings.Split(strings.Trim(path, "/"), "/")
	for _, seg := range segs {
		if seg == "." || seg == ".." || (seg == "" && len(segs) > 1) {
			return fail("resource %q has an empty, \".\" or \"..\" path segment", r)
		}
	}
	return nil
}

// Scope grants some verbs on a resource, optionally behind approval and
// optionally limited to fixed argument values.
type Scope struct {
	Resource    string              `json:"resource"`
	Verbs       []string            `json:"verbs"`
	Approval    bool                `json:"approval"`
	Constraints map[string][]string `json:"constraints,omitempty"`
}

// NewScope builds a scope with sorted verbs and constraint values.
func NewScope(resource string, verbs []string, approval bool, constraints map[string][]string) Scope {
	v := append([]string(nil), verbs...)
	sort.Strings(v)
	var cons map[string][]string
	if len(constraints) > 0 {
		cons = map[string][]string{}
		for k, vals := range constraints {
			c := append([]string(nil), vals...)
			sort.Strings(c)
			cons[k] = c
		}
	}
	return Scope{Resource: resource, Verbs: v, Approval: approval, Constraints: cons}
}

// Describe renders the scope in plain words for a plan screen and the log.
func (s Scope) Describe() string {
	text := strings.Join(s.Verbs, ", ") + " on " + s.Resource
	keys := make([]string, 0, len(s.Constraints))
	for k := range s.Constraints {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		text += fmt.Sprintf(" (%s: %s only)", k, strings.Join(s.Constraints[k], ", "))
	}
	if s.Approval {
		text += " - asks a person first"
	}
	return text
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// asStrings flattens an argument value into strings for constraint checks. A
// number, true and false count as the text they have in JSON, which is also
// how the log holds them. It reports false for a value that no fixed text can
// stand for: an object, or a list with anything but texts, numbers, true and
// false in it.
func asStrings(v any) ([]string, bool) {
	switch x := v.(type) {
	case nil:
		return nil, true
	case []string:
		return x, true
	case []any:
		out := make([]string, 0, len(x))
		for _, e := range x {
			s, ok := asText(e)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	}
	s, ok := asText(v)
	return []string{s}, ok
}

func asText(v any) (string, bool) {
	if s, ok := v.(string); ok {
		return s, true
	}
	raw, err := json.Marshal(v)
	if err != nil || len(raw) == 0 || strings.ContainsRune(`{["n`, rune(raw[0])) {
		return "", false
	}
	return string(raw), true
}

// errNoMatch means a scope simply does not apply (wrong verb or resource).
var errNoMatch = errors.New("no match")

// Check returns nil if this scope allows the call.
func (s Scope) Check(resource, verb string, args map[string]any) error {
	if !contains(s.Verbs, verb) || !Covers(s.Resource, resource) {
		return errNoMatch
	}
	keys := make([]string, 0, len(s.Constraints))
	for k := range s.Constraints {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		allowed := s.Constraints[k]
		vals, ok := asStrings(args[k])
		if !ok || len(vals) == 0 {
			return fail("this task may only use %s: %s", k, strings.Join(allowed, ", "))
		}
		for _, v := range vals {
			if !contains(allowed, v) {
				return fail("this task may only use %s: %s", k, strings.Join(allowed, ", "))
			}
		}
	}
	return nil
}

// Within reports whether s is the same as or narrower than parent.
//
// Fixed argument values need care. A child may keep fewer of the values its
// parent fixed. Where the parent fixed nothing, a child may fix whatever it
// likes. But a child may not fix a new argument next to ones its parent
// already fixed. The rules read a plan that fixes one destination as closing
// all the others (see package policy), so a child that "fixed" a cc of its
// own choosing would be opening something its parent's plan had closed.
func (s Scope) Within(parent Scope) bool {
	if !Covers(parent.Resource, s.Resource) {
		return false
	}
	for _, v := range s.Verbs {
		if !contains(parent.Verbs, v) {
			return false
		}
	}
	if parent.Approval && !s.Approval {
		return false
	}
	if len(parent.Constraints) > 0 && len(s.Constraints) != len(parent.Constraints) {
		return false
	}
	for k, allowed := range parent.Constraints {
		mine, ok := s.Constraints[k]
		if !ok {
			return false
		}
		for _, v := range mine {
			if !contains(allowed, v) {
				return false
			}
		}
	}
	return true
}

// Grant is the signed content of a token.
type Grant struct {
	TokenID   string   `json:"token_id"`
	TaskID    string   `json:"task_id"`
	Scopes    []Scope  `json:"scopes"`
	ExpiresAt int64    `json:"expires_at"` // Unix seconds
	Lineage   []string `json:"lineage,omitempty"`
	User      string   `json:"user,omitempty"` // the person the task runs for
}

// Matching returns every scope that allows the call, in the order the grant
// lists them, or an explanation of why none does.
func (g Grant) Matching(resource, verb string, args map[string]any) ([]*Scope, error) {
	var out []*Scope
	var why error
	for i := range g.Scopes {
		err := g.Scopes[i].Check(resource, verb, args)
		switch {
		case err == nil:
			out = append(out, &g.Scopes[i])
		case !errors.Is(err, errNoMatch):
			why = err
		}
	}
	if len(out) > 0 {
		return out, nil
	}
	if why != nil {
		return nil, why
	}
	return nil, fail("this task has no grant to %s %s", verb, resource)
}

// FindScope returns one scope that allows the call, preferring one that needs
// no approval, or an explanation of why none does.
func (g Grant) FindScope(resource, verb string, args map[string]any) (*Scope, error) {
	all, err := g.Matching(resource, verb, args)
	if err != nil {
		return nil, err
	}
	for _, s := range all {
		if !s.Approval {
			return s, nil
		}
	}
	return all[0], nil
}

func newID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// New makes a grant for a task that lasts ttl from now.
func New(taskID string, scopes []Scope, ttl time.Duration, now time.Time, user string) Grant {
	return Grant{TokenID: newID(), TaskID: taskID, Scopes: scopes, ExpiresAt: now.Add(ttl).Unix(), User: user}
}

// Attenuate makes a narrower grant for a sub-agent. Scopes intersect; they never add up.
// ttl of zero keeps the parent's expiry.
func Attenuate(parent Grant, scopes []Scope, ttl time.Duration, now time.Time) (Grant, error) {
	for _, c := range scopes {
		ok := false
		for _, p := range parent.Scopes {
			if c.Within(p) {
				ok = true
				break
			}
		}
		if !ok {
			return Grant{}, fail("'%s' exceeds the parent grant", c.Describe())
		}
	}
	exp := parent.ExpiresAt
	if ttl > 0 {
		if e := now.Add(ttl).Unix(); e < exp {
			exp = e
		}
	}
	lineage := append(append([]string(nil), parent.Lineage...), parent.TokenID)
	return Grant{TokenID: newID(), TaskID: parent.TaskID, Scopes: scopes, ExpiresAt: exp, Lineage: lineage, User: parent.User}, nil
}

var b64 = base64.RawURLEncoding.Strict()

func mac(secret []byte, msg string) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(msg))
	return m.Sum(nil)
}

// Mint signs a grant into a token string.
func Mint(g Grant, secret []byte) (string, error) {
	if len(secret) < 32 {
		return "", errors.New("token: secret must be at least 32 bytes")
	}
	body, err := json.Marshal(g)
	if err != nil {
		return "", err
	}
	signed := prefix + b64.EncodeToString(body)
	return signed + "." + b64.EncodeToString(mac(secret, signed)), nil
}

// Verifier checks tokens.
type Verifier struct {
	Secret    []byte
	Now       func() time.Time     // defaults to time.Now
	IsRevoked func(id string) bool // optional
}

// Verify returns the grant inside a token if the token is genuine, unexpired and not revoked.
func (v Verifier) Verify(tok string) (Grant, error) {
	if !strings.HasPrefix(tok, prefix) {
		return Grant{}, fail("malformed token")
	}
	i := strings.LastIndexByte(tok, '.')
	if i <= len(prefix) {
		return Grant{}, fail("malformed token")
	}
	signed, sig := tok[:i], tok[i+1:]
	// Compare the signature as text, not as decoded bytes. A base64 decoder
	// skips line breaks, so decoding first would accept many spellings of one
	// token. A token has exactly one.
	want := b64.EncodeToString(mac(v.Secret, signed))
	if !hmac.Equal([]byte(sig), []byte(want)) {
		return Grant{}, fail("token signature doesn't match; it was altered or forged")
	}
	body, err := b64.DecodeString(signed[len(prefix):])
	if err != nil {
		return Grant{}, fail("malformed token")
	}
	var g Grant
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&g); err != nil || g.TokenID == "" || g.TaskID == "" {
		return Grant{}, fail("malformed token")
	}
	now := time.Now
	if v.Now != nil {
		now = v.Now
	}
	if now().Unix() >= g.ExpiresAt {
		return Grant{}, fail("this task's access has expired")
	}
	if v.IsRevoked != nil {
		for _, id := range append([]string{g.TokenID}, g.Lineage...) {
			if v.IsRevoked(id) {
				return Grant{}, fail("this task's access was revoked")
			}
		}
	}
	return g, nil
}
