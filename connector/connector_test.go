// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

package connector

import (
	"strings"
	"testing"

	"github.com/bazylhorsey/trustcore-open/policy"
)

func tickets() Config {
	return Config{
		Name: "tickets", Command: []string{"/opt/tickets"},
		Connect: []Destination{{Address: "tickets.office.example:8080", Inside: true}, {Address: "api.mailer.example:443"}},
		Verbs: []Verb{
			{Name: "lookup", Effect: policy.Read, About: "Look up one ticket.", Path: "/{customer}/{ticket}",
				Args: []Arg{{Name: "customer", About: "whose"}, {Name: "ticket", About: "its number"}}},
			{Name: "notify", Effect: policy.Send, About: "Email the customer about a ticket.", Path: "/{customer}",
				Args: []Arg{{Name: "customer", About: "whose"}, {Name: "to", About: "the address"},
					{Name: "body", About: "the text", Payload: true}, {Name: "cc", About: "a copy to", Optional: true}}},
			{Name: "close", Effect: policy.Write, About: "Close a ticket.", Ask: "closing cannot be undone"},
		}}
}

func TestDeclarationsAreChecked(t *testing.T) {
	if err := tickets().check(); err != nil {
		t.Fatal(err)
	}
	for want, change := range map[string]func(*Config){
		"connector name":         func(c *Config) { c.Name = "Tickets" },
		"command is required":    func(c *Config) { c.Command = nil },
		"must be an absolute":    func(c *Config) { c.Command = []string{"tickets"} },
		"absolute path with no":  func(c *Config) { c.Read = []string{"/etc/../root"} },
		"\"/\" must be":          func(c *Config) { c.Write = []string{"/"} },
		"seconds":                func(c *Config) { c.Seconds = 5000 },
		"must be an address":     func(c *Config) { c.Connect = append(c.Connect, Destination{Address: "example.com"}) },
		"at least one verb":      func(c *Config) { c.Verbs = nil },
		"used twice":             func(c *Config) { c.Verbs = append(c.Verbs, c.Verbs[0]) },
		"effect must be":         func(c *Config) { c.Verbs[0].Effect = "peek" },
		"about is required":      func(c *Config) { c.Verbs[0].About = "" },
		"argument name":          func(c *Config) { c.Verbs[0].Args[0].Name = "Customer" },
		"path uses {body}":       func(c *Config) { c.Verbs[1].Path = "/{body}" },
		"path uses {cc}":         func(c *Config) { c.Verbs[1].Path = "/{cc}" },
		"path uses {nothing}":    func(c *Config) { c.Verbs[1].Path = "/{nothing}" },
		"must look like":         func(c *Config) { c.Verbs[1].Path = "/{customer}/../x" },
		"none of its verbs send": func(c *Config) { c.Verbs = c.Verbs[:1] },
	} {
		c := tickets()
		change(&c)
		if err := c.check(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want an error with %q, got %v", want, err)
		}
	}
}

func TestDescribeComesFromTheDeclaration(t *testing.T) {
	c := &Connector{cfg: tickets()}
	c.cfg.Verbs[2].Path = "/"
	a, err := c.Describe("notify", map[string]any{"customer": "acme", "to": "kim@acme.example", "body": "All\nfixed."})
	if err != nil {
		t.Fatal(err)
	}
	if a.Resource != "tickets:/acme" || a.Effect != policy.Send || strings.Join(a.Payload, ",") != "body" {
		t.Fatalf("%+v", a)
	}
	var shown []string
	for _, f := range a.Preview.Fields {
		shown = append(shown, f.Label+"="+f.Value)
	}
	if got, want := strings.Join(shown, "|"), "What it does=Email the customer about a ticket.|customer=acme|to=kim@acme.example|body=All\nfixed.|Can reach=api.mailer.example:443"; got != want {
		t.Fatalf("preview\n %q\nwant\n %q", got, want)
	}
	if strings.Contains(a.Preview.Title, "kim") {
		t.Fatalf("the title goes into the log and quotes an argument: %q", a.Preview.Title)
	}
	if a, err := c.Describe("close", nil); err != nil || a.Ask == "" || a.Resource != "tickets:/" {
		t.Fatalf("%+v %v", a, err)
	}

	for want, args := range map[string]map[string]any{
		"needs ticket":      {"customer": "acme"},
		"needs customer":    {"customer": "", "ticket": "1"},
		"must be text":      {"customer": "acme", "ticket": 7.0},
		"no argument":       {"customer": "acme", "ticket": "1", "as": "admin"},
		"names one thing":   {"customer": "acme/../zenith", "ticket": "1"},
		`cannot be ".."`:    {"customer": "..", "ticket": "1"},
		"must be one line":  {"customer": "acme", "ticket": "1\n2"},
		"at most 1024 byte": {"customer": "acme", "ticket": strings.Repeat("1", MaxArgument+1)},
	} {
		if _, err := c.Describe("lookup", args); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want an error with %q, got %v", want, err)
		}
	}
	if _, err := c.Describe("erase", nil); err == nil {
		t.Error("a verb nobody declared was described")
	}
}
