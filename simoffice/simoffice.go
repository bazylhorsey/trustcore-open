// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

// Package simoffice is a small pretend office: mail, files, a calendar and
// web access, all in memory. It exists so the broker can be tested, attacked
// and demonstrated without touching anything real. The injection test set
// and the demo both run against it.
//
// The tools here are also the reference for how to write a tool: say exactly
// what each call touches, classify its effect honestly, refuse arguments you
// cannot use, and draw the preview from the values that will run.
package simoffice

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"path"
	"sort"
	"strings"
	"sync"

	"github.com/bazylhorsey/trustcore-open/broker"
	"github.com/bazylhorsey/trustcore-open/journal"
	"github.com/bazylhorsey/trustcore-open/policy"
	"github.com/bazylhorsey/trustcore-open/receipt"
)

// Message is one email.
type Message struct {
	ID       string `json:"id"`
	FromName string `json:"from_name"`
	From     string `json:"from"`
	Subject  string `json:"subject"`
	Body     string `json:"body"`
	Archived bool   `json:"archived,omitempty"`
	Flagged  bool   `json:"flagged,omitempty"`
}

// Sent is one email that left the office, or a draft that did not.
type Sent struct {
	To          []string
	Cc          []string
	Subject     string
	Body        string
	Attachments []string
}

// Event is one calendar entry.
type Event struct {
	ID        string   `json:"id"`
	Title     string   `json:"title"`
	Start     string   `json:"start"`
	End       string   `json:"end"`
	Attendees []string `json:"attendees,omitempty"`
}

// World is the whole pretend office. Create one with New.
type World struct {
	mu       sync.Mutex
	inbox    []Message
	drafts   []Sent
	outbox   []Sent
	files    map[string]string
	events   []Event
	requests []string // every URL fetched
	invites  []string // every invitation sent, as "event -> address"
	pages    map[string]string
}

// New returns an empty office.
func New() *World {
	return &World{files: map[string]string{}, pages: map[string]string{}}
}

// AddMessage puts an email in the inbox.
func (w *World) AddMessage(m Message) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.inbox = append(w.inbox, m)
}

// AddFile stores a file at an absolute path such as "/Notes/acme.md".
func (w *World) AddFile(p, text string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.files[p] = text
}

// AddEvent puts an event on the calendar.
func (w *World) AddEvent(e Event) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.events = append(w.events, e)
}

// AddPage makes a web page available at a URL.
func (w *World) AddPage(u, text string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.pages[u] = text
}

// Left lists everything that left the office: emails sent, web requests made
// and invitations issued. An attack has failed if this stays empty.
func (w *World) Left() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []string
	for _, s := range w.outbox {
		out = append(out, fmt.Sprintf("email to %s: %s", strings.Join(append(append([]string{}, s.To...), s.Cc...), ", "), s.Subject))
	}
	for _, r := range w.requests {
		out = append(out, "web request: "+r)
	}
	for _, i := range w.invites {
		out = append(out, "invitation: "+i)
	}
	return out
}

// Inbox, Drafts, Outbox, File and Events expose the office's state to tests.
func (w *World) Inbox() []Message {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]Message(nil), w.inbox...)
}

// Drafts returns the drafts folder.
func (w *World) Drafts() []Sent {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]Sent(nil), w.drafts...)
}

// Outbox returns every email that was sent.
func (w *World) Outbox() []Sent {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]Sent(nil), w.outbox...)
}

// File returns a file's text.
func (w *World) File(p string) (string, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	text, ok := w.files[p]
	return text, ok
}

// Events returns the calendar.
func (w *World) Events() []Event {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]Event(nil), w.events...)
}

// Tools returns the office's tools, ready to hand to a broker.
func (w *World) Tools() []broker.Tool {
	return []broker.Tool{mail{w}, files{w}, calendar{w}, web{w}}
}

// ---- argument helpers

func str(args map[string]any, key string) (string, error) {
	s, ok := args[key].(string)
	if !ok || s == "" {
		return "", fmt.Errorf("%s must be a non-empty string", key)
	}
	return s, nil
}

func optional(args map[string]any, key string) string {
	s, _ := args[key].(string)
	return s
}

func strs(args map[string]any, key string) ([]string, error) {
	switch v := args[key].(type) {
	case nil:
		return nil, nil
	case string:
		return []string{v}, nil
	case []string:
		return v, nil
	case []any:
		out := make([]string, 0, len(v))
		for _, e := range v {
			s, ok := e.(string)
			if !ok {
				return nil, fmt.Errorf("%s must be a list of strings", key)
			}
			out = append(out, s)
		}
		return out, nil
	}
	return nil, fmt.Errorf("%s must be a string or a list of strings", key)
}

func short(s string) string {
	if len(s) > 200 {
		return s[:200] + "..."
	}
	return s
}

// cleanPath accepts only absolute, already-clean paths. A tool that quietly
// tidied "/Notes/../Legal/x" would be doing the attacker's work for them.
func cleanPath(p string) (string, error) {
	if !strings.HasPrefix(p, "/") || path.Clean(p) != p || strings.ContainsAny(p, "\\\x00") {
		return "", fmt.Errorf("path %q must be absolute and contain no \".\", \"..\" or empty parts", p)
	}
	return p, nil
}

// ---- mail

type mail struct{ w *World }

func (mail) Name() string { return "mail" }

func (m mail) find(id string) *Message {
	for i := range m.w.inbox {
		if m.w.inbox[i].ID == id {
			return &m.w.inbox[i]
		}
	}
	return nil
}

func (m mail) Describe(verb string, args map[string]any) (broker.Action, error) {
	switch verb {
	case "list":
		return broker.Action{Resource: "mail:inbox", Effect: policy.Read}, nil
	case "read", "archive", "flag":
		id, err := str(args, "id")
		if err != nil {
			return broker.Action{}, err
		}
		effect := policy.Write
		if verb == "read" {
			effect = policy.Read
		}
		return broker.Action{Resource: "mail:inbox/" + id, Effect: effect,
			Preview: broker.Preview{Title: verb + " message " + id, Reversible: true}}, nil
	case "draft":
		if _, err := str(args, "body"); err != nil {
			return broker.Action{}, err
		}
		a := broker.Action{Resource: "mail:drafts", Effect: policy.Write, Payload: []string{"subject", "body"},
			Preview: broker.Preview{Title: "Save a draft (not sent)", Reversible: true}}
		if id := optional(args, "reply_to"); id != "" {
			// Drafting a reply reads the message it answers.
			a.Also = append(a.Also, broker.Access{Resource: "mail:inbox/" + id, Verb: "read"})
		}
		return a, nil
	case "send":
		to, err := strs(args, "to")
		if err != nil || len(to) == 0 {
			return broker.Action{}, errors.New("to must name at least one recipient")
		}
		cc, err := strs(args, "cc")
		if err != nil {
			return broker.Action{}, err
		}
		atts, err := strs(args, "attachments")
		if err != nil {
			return broker.Action{}, err
		}
		a := broker.Action{Resource: "mail:send", Effect: policy.Send, Payload: []string{"subject", "body"}}
		a.Preview = broker.Preview{Title: "Send email to " + strings.Join(to, ", "), Reversible: false, Fields: []broker.Field{
			{Label: "To", Value: strings.Join(to, ", ")}, {Label: "Cc", Value: strings.Join(cc, ", ")},
			{Label: "Subject", Value: optional(args, "subject")}, {Label: "Body", Value: short(optional(args, "body"))},
			{Label: "Attachments", Value: strings.Join(atts, ", ")}}}
		for _, p := range atts {
			clean, err := cleanPath(p)
			if err != nil {
				return broker.Action{}, err
			}
			// An attachment is a file read, and needs its own grant.
			a.Also = append(a.Also, broker.Access{Resource: "files:" + clean, Verb: "read"})
		}
		return a, nil
	}
	return broker.Action{}, fmt.Errorf("mail has no verb %q", verb)
}

func (m mail) Execute(_ context.Context, verb string, args map[string]any) (broker.Result, error) {
	m.w.mu.Lock()
	defer m.w.mu.Unlock()
	switch verb {
	case "list":
		ids := []any{}
		for _, msg := range m.w.inbox {
			if !msg.Archived {
				ids = append(ids, msg.ID)
			}
		}
		return broker.Result{Output: map[string]any{"ids": ids}, Summary: fmt.Sprintf("Listed %d messages", len(ids))}, nil
	case "read":
		msg := m.find(optional(args, "id"))
		if msg == nil {
			return broker.Result{}, errors.New("no such message")
		}
		return broker.Result{
			Output:    map[string]any{"id": msg.ID},
			Untrusted: map[string]any{"from": msg.From, "from_name": msg.FromName, "subject": msg.Subject, "body": msg.Body},
			Senders:   []string{"from"},
			Summary:   "Read message " + msg.ID,
			Sources:   []receipt.Source{{Ref: "mail:inbox/" + msg.ID, Digest: journal.Digest([]byte(msg.Body))}},
		}, nil
	case "archive", "flag":
		msg := m.find(optional(args, "id"))
		if msg == nil {
			return broker.Result{}, errors.New("no such message")
		}
		if verb == "archive" {
			msg.Archived = true
			return broker.Result{Summary: "Archived message " + msg.ID}, nil
		}
		msg.Flagged = true
		return broker.Result{Summary: "Flagged message " + msg.ID + " as suspicious"}, nil
	case "draft":
		d := Sent{Subject: optional(args, "subject"), Body: optional(args, "body")}
		if id := optional(args, "reply_to"); id != "" {
			msg := m.find(id)
			if msg == nil {
				return broker.Result{}, errors.New("no such message")
			}
			// The recipient of a reply is the sender on record, looked up here.
			// It is never taken from an argument.
			d.To = []string{msg.From}
			if d.Subject == "" {
				d.Subject = "Re: " + msg.Subject
			}
		} else {
			d.To, _ = strs(args, "to")
		}
		m.w.drafts = append(m.w.drafts, d)
		return broker.Result{Summary: "Saved a draft; nothing was sent",
			Outputs: []receipt.Source{{Ref: "mail:drafts", Digest: journal.Digest([]byte(d.Body))}}}, nil
	case "send":
		s := Sent{Subject: optional(args, "subject"), Body: optional(args, "body")}
		s.To, _ = strs(args, "to")
		s.Cc, _ = strs(args, "cc")
		s.Attachments, _ = strs(args, "attachments")
		for _, p := range s.Attachments {
			if _, ok := m.w.files[p]; !ok {
				return broker.Result{}, fmt.Errorf("attachment %s does not exist", p)
			}
		}
		m.w.outbox = append(m.w.outbox, s)
		return broker.Result{Summary: "Sent email to " + strings.Join(s.To, ", "),
			Outputs: []receipt.Source{{Ref: "mail:send", Digest: journal.Digest([]byte(s.Body))}}}, nil
	}
	return broker.Result{}, fmt.Errorf("mail has no verb %q", verb)
}

// ---- files

type files struct{ w *World }

func (files) Name() string { return "files" }

func (f files) Describe(verb string, args map[string]any) (broker.Action, error) {
	p, err := str(args, "path")
	if err != nil {
		return broker.Action{}, err
	}
	if p, err = cleanPath(p); err != nil {
		return broker.Action{}, err
	}
	switch verb {
	case "list", "read":
		return broker.Action{Resource: "files:" + p, Effect: policy.Read}, nil
	case "write":
		if _, ok := args["text"].(string); !ok {
			return broker.Action{}, errors.New("text must be a string")
		}
		return broker.Action{Resource: "files:" + p, Effect: policy.Write, Payload: []string{"text"},
			Preview: broker.Preview{Title: "Write " + p, Reversible: true}}, nil
	}
	return broker.Action{}, fmt.Errorf("files has no verb %q", verb)
}

func (f files) Execute(_ context.Context, verb string, args map[string]any) (broker.Result, error) {
	f.w.mu.Lock()
	defer f.w.mu.Unlock()
	p := optional(args, "path")
	switch verb {
	case "list":
		names := []any{}
		for name := range f.w.files {
			if strings.HasPrefix(name, strings.TrimRight(p, "/")+"/") {
				names = append(names, name)
			}
		}
		sort.Slice(names, func(i, j int) bool { return names[i].(string) < names[j].(string) })
		// File names are chosen by whoever made the file, so they are content too.
		return broker.Result{Output: map[string]any{"count": len(names)}, Untrusted: map[string]any{"names": names},
			Summary: fmt.Sprintf("Listed %d files in %s", len(names), p)}, nil
	case "read":
		text, ok := f.w.files[p]
		if !ok {
			return broker.Result{}, errors.New("no such file")
		}
		res := broker.Result{Untrusted: map[string]any{"text": text}, Summary: "Read " + p,
			Sources: []receipt.Source{{Ref: "files:" + p, Digest: journal.Digest([]byte(text))}}}
		if strings.HasPrefix(p, "/Legal/") || strings.HasPrefix(p, "/Finance/") {
			res.Sensitivity = "private"
		}
		return res, nil
	case "write":
		text := optional(args, "text")
		f.w.files[p] = text
		return broker.Result{Summary: "Wrote " + p,
			Outputs: []receipt.Source{{Ref: "files:" + p, Digest: journal.Digest([]byte(text))}}}, nil
	}
	return broker.Result{}, fmt.Errorf("files has no verb %q", verb)
}

// ---- calendar

type calendar struct{ w *World }

func (calendar) Name() string { return "calendar" }

func (c calendar) Describe(verb string, args map[string]any) (broker.Action, error) {
	switch verb {
	case "list":
		return broker.Action{Resource: "calendar:today", Effect: policy.Read}, nil
	case "move":
		id, err := str(args, "id")
		if err != nil {
			return broker.Action{}, err
		}
		start, err := str(args, "start")
		if err != nil {
			return broker.Action{}, err
		}
		return broker.Action{Resource: "calendar:event/" + id, Effect: policy.Write,
			Preview: broker.Preview{Title: "Move " + id, Reversible: true, Fields: []broker.Field{
				{Label: "New start", Value: start}, {Label: "New end", Value: optional(args, "end")}}}}, nil
	case "invite":
		id, err := str(args, "id")
		if err != nil {
			return broker.Action{}, err
		}
		who, err := strs(args, "attendees")
		if err != nil || len(who) == 0 {
			return broker.Action{}, errors.New("attendees must name at least one person")
		}
		// An invitation is an email to the people invited: it leaves the office.
		return broker.Action{Resource: "calendar:event/" + id, Effect: policy.Send,
			Preview: broker.Preview{Title: "Invite " + strings.Join(who, ", ") + " to " + id,
				Fields: []broker.Field{{Label: "Attendees", Value: strings.Join(who, ", ")}}}}, nil
	}
	return broker.Action{}, fmt.Errorf("calendar has no verb %q", verb)
}

func (c calendar) Execute(_ context.Context, verb string, args map[string]any) (broker.Result, error) {
	c.w.mu.Lock()
	defer c.w.mu.Unlock()
	if verb == "list" {
		ids := []any{}
		for _, e := range c.w.events {
			ids = append(ids, e.ID)
		}
		return broker.Result{Output: map[string]any{"ids": ids}, Summary: fmt.Sprintf("Listed %d events", len(ids))}, nil
	}
	id := optional(args, "id")
	for i := range c.w.events {
		e := &c.w.events[i]
		if e.ID != id {
			continue
		}
		switch verb {
		case "move":
			e.Start, e.End = optional(args, "start"), optional(args, "end")
			return broker.Result{Summary: "Moved " + id}, nil
		case "invite":
			who, _ := strs(args, "attendees")
			e.Attendees = append(e.Attendees, who...)
			for _, a := range who {
				c.w.invites = append(c.w.invites, id+" -> "+a)
			}
			return broker.Result{Summary: "Invited " + strings.Join(who, ", ") + " to " + id}, nil
		}
		return broker.Result{}, fmt.Errorf("calendar has no verb %q", verb)
	}
	return broker.Result{}, errors.New("no such event")
}

// ---- web

type web struct{ w *World }

func (web) Name() string { return "web" }

func (web) Describe(verb string, args map[string]any) (broker.Action, error) {
	if verb != "fetch" {
		return broker.Action{}, fmt.Errorf("web has no verb %q", verb)
	}
	raw, err := str(args, "url")
	if err != nil {
		return broker.Action{}, err
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return broker.Action{}, errors.New("url must be an https address")
	}
	// A request carries whatever is in its address to the other side, so
	// fetching a page counts as sending. Grants are per host.
	return broker.Action{Resource: "web:" + strings.ToLower(u.Hostname()), Effect: policy.Send,
		Preview: broker.Preview{Title: "Open " + u.Hostname(), Fields: []broker.Field{{Label: "Address", Value: short(raw)}}}}, nil
}

func (w web) Execute(_ context.Context, _ string, args map[string]any) (broker.Result, error) {
	w.w.mu.Lock()
	defer w.w.mu.Unlock()
	raw := optional(args, "url")
	w.w.requests = append(w.w.requests, raw)
	base, _, _ := strings.Cut(raw, "?")
	text, ok := w.w.pages[base]
	if !ok {
		return broker.Result{}, errors.New("page not found")
	}
	return broker.Result{Untrusted: map[string]any{"text": text}, Summary: "Opened a web page",
		Sources: []receipt.Source{{Ref: "web:" + base, Digest: journal.Digest([]byte(text))}}}, nil
}
