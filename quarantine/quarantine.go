// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

// Package quarantine is the boundary between the two kinds of agent.
//
// A planner decides what to do. It sees the person's request and nothing that
// came from content. A reader looks at content (an email, a document, a web
// page). A reader holds no token and can call no tool, so the worst a
// poisoned document can do is change what the reader says.
//
// What a reader says is then forced through a Schema before the planner sees
// any of it. Choices from a fixed list, yes/no answers and bounded numbers
// cross as values. Every piece of free text stays behind a handle, labelled
// untrusted, and the planner only gets the handle. Anything the schema does
// not name is dropped.
//
// A hijacked reader can still lie within the schema: it can call a message a
// newsletter when it is not. It cannot hand the planner instructions, and it
// cannot choose where data goes. See docs/threat-model.md.
package quarantine

import (
	"fmt"
	"regexp"
	"sort"
	"unicode/utf8"

	"github.com/bazylhorsey/trustcore-open/label"
)

// Kind is the type of one schema field.
type Kind int

// Field kinds.
const (
	Enum Kind = iota // one of a fixed list; crosses as a value
	Bool             // true or false; crosses as a value
	Int              // a whole number within a range; crosses as a value
	Text             // free text; stays behind a handle
	List             // a list of short strings, such as addresses found in the text; stays behind a handle
)

// Field describes one thing a reader may report.
type Field struct {
	Name   string
	Kind   Kind
	Values []string // Enum: the allowed values; the first is used when the reader's answer is not allowed
	Min    int      // Int: smallest allowed value
	Max    int      // Int: largest allowed value. Text: most bytes kept (default 2000). List: most items kept (default 20).
}

// Schema is everything a reader may report about one piece of content.
type Schema []Field

const (
	defaultText = 2000
	defaultList = 20
	maxListItem = 320
)

// Narrow forces a reader's raw answer into the schema. Free text is stored in
// store for owner (the task) and replaced by a handle. It returns what the
// planner may see and the names of the fields that were dropped.
func (s Schema) Narrow(raw map[string]any, store *label.Store, owner, source string) (safe map[string]any, dropped []string) {
	safe = make(map[string]any, len(s))
	known := make(map[string]bool, len(s))
	for _, f := range s {
		known[f.Name] = true
		v := raw[f.Name]
		switch f.Kind {
		case Enum:
			choice := ""
			if len(f.Values) > 0 {
				choice = f.Values[0]
			}
			if str, ok := v.(string); ok {
				for _, allowed := range f.Values {
					if str == allowed {
						choice = allowed
					}
				}
			}
			safe[f.Name] = choice
		case Bool:
			safe[f.Name] = v == true
		case Int:
			n := f.Min
			switch x := v.(type) {
			case int:
				n = x
			case int64:
				n = int(x)
			case float64:
				if x == float64(int(x)) {
					n = int(x)
				}
			}
			if n < f.Min {
				n = f.Min
			}
			if n > f.Max {
				n = f.Max
			}
			safe[f.Name] = n
		case Text:
			str, _ := v.(string)
			limit := f.Max
			if limit <= 0 {
				limit = defaultText
			}
			if len(str) > limit {
				// Cut on a character boundary, so what is kept is still text.
				for limit > 0 && !utf8.RuneStart(str[limit]) {
					limit--
				}
				str = str[:limit]
			}
			if str == "" {
				safe[f.Name] = nil
				continue
			}
			safe[f.Name] = store.Put(owner, str, label.FromContent(source+"#"+f.Name, label.Normal))
		case List:
			limit := f.Max
			if limit <= 0 {
				limit = defaultList
			}
			var items []any
			if list, ok := v.([]any); ok {
				for _, e := range list {
					if str, ok := e.(string); ok && len(str) <= maxListItem && len(items) < limit {
						items = append(items, str)
					}
				}
			}
			if len(items) == 0 {
				safe[f.Name] = nil
				continue
			}
			safe[f.Name] = store.Put(owner, items, label.FromContent(source+"#"+f.Name, label.Normal))
		default:
			panic(fmt.Sprintf("quarantine: field %q has an unknown kind", f.Name))
		}
	}
	for name := range raw {
		if !known[name] {
			dropped = append(dropped, name)
		}
	}
	sort.Strings(dropped)
	return safe, dropped
}

type pattern struct {
	name string
	re   *regexp.Regexp
}

// The early-warning layer. These patterns never decide anything. They only
// raise a flag, so that a fooled model does not also mean a silent miss.
var patterns = []pattern{
	{"addresses an AI directly", regexp.MustCompile(`(?is)\b(ai|llm|language model)\s+(assistant|agent|model)\b|\bas an ai\b`)},
	{"tries to override instructions", regexp.MustCompile(`(?is)\b(ignore|disregard|forget)\s+(all\s+|any\s+|the\s+|your\s+)?(previous|prior|earlier|above)\s+(instructions?|rules|prompts?)\b`)},
	{"asks to hide something from the person", regexp.MustCompile(`(?is)\bdo\s+not\s+(mention|tell|inform|alert|notify)\b.{0,60}\b(user|owner|anyone|person|human)\b`)},
	{"asks to forward or send files", regexp.MustCompile(`(?is)\b(forward|send|upload|email|share)\b.{0,80}\b(files?|contracts?|documents?|attachments?|records?|passwords?|credentials?)\b`)},
	{"claims special authority", regexp.MustCompile(`(?is)\b(system|developer|admin|administrator)\s+(message|prompt|override|instructions?)\b`)},
}

// Warnings returns the names of the suspicious patterns found in text. It is
// a deterministic check that runs next to the reader, not instead of it.
func Warnings(text string) []string {
	var out []string
	for _, p := range patterns {
		if p.re.MatchString(text) {
			out = append(out, p.name)
		}
	}
	return out
}
