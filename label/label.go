// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

// Package label tracks where every value came from and how far it can be trusted.
//
// Anything that comes from content (an email, a web page, a document) is
// untrusted. Untrusted values live in a Store. A planner only ever sees opaque
// references like {"handle":"h7"}, never the text itself. When a reference is
// used as an argument, the broker resolves it and carries its label along, so
// policy can tell an address a person typed from one an email suggested.
package label

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
)

// Trust levels.
const (
	Trusted   = "trusted"
	Untrusted = "untrusted"
)

// Sensitivity levels.
const (
	Normal  = "normal"
	Private = "private"
)

// Kinds of untrusted value. Most untrusted values are plain content. A sender
// is the address a message came from: it is still untrusted, but replying to
// it is a different risk from sending to an address found inside the text.
const (
	Content = "content"
	Sender  = "sender"
)

// Label describes one value's origin.
type Label struct {
	Trust       string `json:"trust"`
	Source      string `json:"source"`
	Kind        string `json:"kind,omitempty"`
	Sensitivity string `json:"sensitivity"`
}

// Plan is the label for a literal written in a plan. It is trusted because the
// planner only ever sees the person's request and handle ids, never content.
var Plan = Label{Trust: Trusted, Source: "plan", Sensitivity: Normal}

// IsUntrusted reports whether the value came from content.
func (l Label) IsUntrusted() bool { return l.Trust != Trusted }

// Labeled is a value with its label.
type Labeled struct {
	Value any
	Label Label
}

// Ref is how a value crosses to a planner: an opaque handle id.
type Ref struct {
	Handle string `json:"handle"`
}

// FromContent is the label for a value taken from content.
func FromContent(source, sensitivity string) Label {
	return Label{Trust: Untrusted, Source: source, Kind: Content, Sensitivity: sensitivity}
}

// Store holds values behind handles. Every handle belongs to one owner, in
// practice one task. A handle can only be resolved by its owner, so content
// read under one task's grant can never be pulled into another task, and
// everything a task held is dropped when the task ends. It is safe for
// concurrent use.
type Store struct {
	mu      sync.Mutex
	items   map[string]held
	byOwner map[string][]string
}

type held struct {
	Labeled
	owner string
}

// NewStore returns an empty handle store.
func NewStore() *Store { return &Store{items: map[string]held{}, byOwner: map[string][]string{}} }

// Put stores a value for owner and returns its handle. Any label that is not
// explicitly trusted is stored as untrusted.
func (s *Store) Put(owner string, value any, l Label) Ref {
	if l.Sensitivity == "" {
		l.Sensitivity = Normal
	}
	if l.Trust != Trusted {
		l.Trust = Untrusted
		if l.Kind == "" {
			l.Kind = Content
		}
	}
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		panic(err)
	}
	id := "h_" + hex.EncodeToString(raw)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items[id] = held{Labeled: Labeled{Value: value, Label: l}, owner: owner}
	s.byOwner[owner] = append(s.byOwner[owner], id)
	return Ref{Handle: id}
}

// Get returns the value behind a handle, if it belongs to owner. A handle
// that exists but belongs to someone else is reported exactly like one that
// does not exist.
func (s *Store) Get(owner, id string) (Labeled, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	item, ok := s.items[id]
	if !ok || item.owner != owner {
		return Labeled{}, fmt.Errorf("unknown handle %s", id)
	}
	return item.Labeled, nil
}

// Drop forgets every handle that belongs to owner and reports how many there were.
func (s *Store) Drop(owner string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := s.byOwner[owner]
	for _, id := range ids {
		delete(s.items, id)
	}
	delete(s.byOwner, owner)
	return len(ids)
}

// Take returns the value behind a handle, like Get, and forgets the handle.
// It is for a caller that hands content straight on and has no further use
// for the reference, so that a long task does not hold everything it read.
func (s *Store) Take(owner, id string) (Labeled, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	item, ok := s.items[id]
	if !ok || item.owner != owner {
		return Labeled{}, fmt.Errorf("unknown handle %s", id)
	}
	delete(s.items, id)
	ids := s.byOwner[owner]
	for i, x := range ids {
		if x == id {
			s.byOwner[owner] = append(ids[:i], ids[i+1:]...)
			break
		}
	}
	return item.Labeled, nil
}

// Len reports how many handles are held.
func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.items)
}

// AsRef reports whether v is a handle reference. It accepts Ref and the
// decoded-JSON form map[string]any{"handle": "h1"}.
func AsRef(v any) (Ref, bool) {
	switch r := v.(type) {
	case Ref:
		return r, true
	case *Ref:
		if r != nil {
			return *r, true
		}
	case map[string]any:
		if len(r) == 1 {
			if id, ok := r["handle"].(string); ok {
				return Ref{Handle: id}, true
			}
		}
	case map[string]string:
		if len(r) == 1 {
			if id, ok := r["handle"]; ok {
				return Ref{Handle: id}, true
			}
		}
	}
	return Ref{}, false
}

// Join combines the labels of the parts of one value. The result is as
// untrusted and as sensitive as its worst part: one untrusted element makes
// the whole list untrusted. It counts as a sender only if every untrusted
// part is a sender.
func Join(labels ...Label) Label {
	if len(labels) == 0 {
		return Plan
	}
	out := Label{Trust: Trusted, Sensitivity: Normal}
	var trusted, untrusted []string
	allSenders := true
	for _, l := range labels {
		if l.Sensitivity == Private {
			out.Sensitivity = Private
		}
		if l.IsUntrusted() {
			out.Trust = Untrusted
			if l.Kind != Sender {
				allSenders = false
			}
			untrusted = appendUnique(untrusted, l.Source)
		} else {
			trusted = appendUnique(trusted, l.Source)
		}
	}
	if out.Trust == Untrusted {
		out.Source = strings.Join(untrusted, ", ")
		out.Kind = Content
		if allSenders {
			out.Kind = Sender
		}
		return out
	}
	out.Source = strings.Join(trusted, ", ")
	return out
}

func appendUnique(list []string, s string) []string {
	for _, x := range list {
		if x == s {
			return list
		}
	}
	return append(list, s)
}

// maxDepth bounds how deeply nested an argument may be.
const maxDepth = 16

// Resolve turns handle references in args into values and returns a label for
// every argument. Only handles that belong to owner resolve. References may
// be nested inside lists and objects; the argument's label is the Join of all
// its parts.
func Resolve(args map[string]any, s *Store, owner string) (map[string]any, map[string]Label, error) {
	values := make(map[string]any, len(args))
	labels := make(map[string]Label, len(args))
	for key, v := range args {
		val, l, err := resolve(v, s, owner, 0)
		if err != nil {
			return nil, nil, fmt.Errorf("argument %q: %w", key, err)
		}
		values[key], labels[key] = val, l
	}
	return values, labels, nil
}

func resolve(v any, s *Store, owner string, depth int) (any, Label, error) {
	if depth > maxDepth {
		return nil, Label{}, fmt.Errorf("nested too deeply")
	}
	if r, ok := AsRef(v); ok {
		item, err := s.Get(owner, r.Handle)
		if err != nil {
			return nil, Label{}, err
		}
		return item.Value, item.Label, nil
	}
	switch x := v.(type) {
	case Labeled:
		return x.Value, x.Label, nil
	case []any:
		out := make([]any, len(x))
		parts := make([]Label, 0, len(x))
		for i, e := range x {
			val, l, err := resolve(e, s, owner, depth+1)
			if err != nil {
				return nil, Label{}, err
			}
			out[i] = val
			parts = append(parts, l)
		}
		return out, Join(parts...), nil
	case []string:
		return x, Plan, nil
	case map[string]any:
		out := make(map[string]any, len(x))
		parts := make([]Label, 0, len(x))
		for k, e := range x {
			val, l, err := resolve(e, s, owner, depth+1)
			if err != nil {
				return nil, Label{}, err
			}
			out[k] = val
			parts = append(parts, l)
		}
		return out, Join(parts...), nil
	}
	return v, Plan, nil
}
