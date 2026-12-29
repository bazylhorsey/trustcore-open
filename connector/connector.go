// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

// Package connector lets a broker act through programs it does not trust.
//
// A tool written in Go is part of the broker's own process, so it has to be
// reviewed as closely as the broker. A connector is a separate program, in
// any language, that reaches one other system: a ticket tracker, a records
// database, a mail service. It is run once for each call, in a sandbox, and
// it is trusted with as little as the sandbox can manage:
//
//   - What a call does is declared by an administrator in Config, not by the
//     program. The program is never asked what it is about to do.
//   - The declaration is enforced. A verb declared as "read" runs with nowhere
//     to write and no way to reach anything outside the office. Only a "send",
//     which always waits for a person, can reach an outside address.
//   - The program sees the files listed for it and the system's own programs
//     and libraries. It cannot open the broker's key, its log, its sockets or
//     anybody's documents, and it cannot make a network connection. It asks
//     the broker for one to an address on its list, and is handed the
//     connected socket.
//   - Whatever it returns, including its error messages, is content. It gets
//     the same labels as the text of an email.
//   - When the call is over every process it started is gone.
//
// Running a connector needs Linux 6.2 or newer with Landlock, on x86-64 or
// 64-bit Arm. Anywhere else Open refuses, because a connector without its
// sandbox would be a program with the broker's own rights.
package connector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/bazylhorsey/trustcore-open/broker"
	"github.com/bazylhorsey/trustcore-open/journal"
	"github.com/bazylhorsey/trustcore-open/policy"
	"github.com/bazylhorsey/trustcore-open/receipt"
)

// Limits on one call.
const (
	DefaultSeconds = 30
	MaxSeconds     = 600
	MaxResult      = 256 << 10 // bytes a connector may return
	MaxPayload     = 256 << 10 // bytes in one argument that carries content
	MaxArgument    = 1 << 10   // bytes in any other argument
	maxRunning     = 4         // calls to one connector at the same time
	maxConnections = 32        // connections one call may ask for
)

// Config declares one connector. An administrator writes it.
type Config struct {
	// Name is how agents, grants and the log refer to the connector. Its
	// resources are named after it: tickets:/acme/T-41.
	Name string `json:"name"`

	// Command is the program, as an absolute path, and its fixed arguments.
	Command []string `json:"command"`

	// Read lists files and directories the program may read besides the
	// system's own: its settings, a file with its password. Write lists
	// directories it may also change, in verbs that write or send.
	Read  []string `json:"read,omitempty"`
	Write []string `json:"write,omitempty"`

	// Connect lists every address the program may ask to be connected to.
	Connect []Destination `json:"connect,omitempty"`

	// Seconds is how long one call may take. Default 30.
	Seconds int `json:"seconds,omitempty"`

	Verbs []Verb `json:"verbs"`
}

// Destination is an address a connector may be connected to.
type Destination struct {
	Address string `json:"address"` // host:port

	// Inside says the address is part of the office. Any verb can use it. An
	// address that is not inside can be used only by a verb that sends.
	Inside bool `json:"inside,omitempty"`
}

// Verb is one thing a connector can be asked to do.
type Verb struct {
	Name string `json:"name"`

	// Effect is what the verb does: read, write or send. The sandbox holds
	// the program to it.
	Effect policy.Effect `json:"effect"`

	// About says what the verb does, for the agent choosing it and for the
	// person approving it.
	About string `json:"about"`

	// Path is what the verb acts on, with arguments in braces, for example
	// "/{customer}/{ticket}". Grants are matched against it. Default "/".
	Path string `json:"path,omitempty"`

	// Ask, when not empty, makes every call wait for a person and says why. A
	// send always waits, with or without it.
	Ask string `json:"ask,omitempty"`

	Args []Arg `json:"args,omitempty"`
}

// Arg is one argument of a verb. Its value is always text.
type Arg struct {
	Name  string `json:"name"`
	About string `json:"about"`

	// Payload says the argument carries content rather than a destination.
	// Untrusted content may fill it. For a send, every other argument is
	// treated as deciding where something goes.
	Payload bool `json:"payload,omitempty"`

	Optional bool `json:"optional,omitempty"`
}

var (
	nameRE        = regexp.MustCompile(`^[a-z][a-z0-9-]{0,20}$`)
	wordRE        = regexp.MustCompile(`^[a-z][a-z0-9_]{0,30}$`)
	placeholderRE = regexp.MustCompile(`\{([^{}]*)\}`)
)

func (v Verb) arg(name string) (Arg, bool) {
	for _, a := range v.Args {
		if a.Name == name {
			return a, true
		}
	}
	return Arg{}, false
}

// check reports the first thing wrong with a declaration.
func (c Config) check() error {
	if !nameRE.MatchString(c.Name) {
		return fmt.Errorf("connector name %q must be lowercase letters, digits and hyphens", c.Name)
	}
	bad := func(format string, a ...any) error {
		return fmt.Errorf("connector %q: %s", c.Name, fmt.Sprintf(format, a...))
	}
	if len(c.Command) == 0 {
		return bad("command is required")
	}
	paths := append([]string{c.Command[0]}, c.Read...)
	for _, p := range append(paths, c.Write...) {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
			return bad("%q must be an absolute path with no \".\" or \"..\" in it", p)
		}
	}
	if c.Seconds < 0 || c.Seconds > MaxSeconds {
		return bad("seconds must be between 1 and %d", MaxSeconds)
	}
	outside := false
	for _, d := range c.Connect {
		host, port, err := net.SplitHostPort(d.Address)
		if n, perr := strconv.ParseUint(port, 10, 16); err != nil || perr != nil || n == 0 || host == "" {
			return bad("%q must be an address such as tickets.example.com:443", d.Address)
		}
		outside = outside || !d.Inside
	}
	if len(c.Verbs) == 0 {
		return bad("it needs at least one verb")
	}
	seen, sends := map[string]bool{}, false
	for _, v := range c.Verbs {
		if !wordRE.MatchString(v.Name) || seen[v.Name] {
			return bad("verb name %q is not valid, or is used twice", v.Name)
		}
		seen[v.Name] = true
		if !v.Effect.Valid() {
			return bad("%s: effect must be read, write or send", v.Name)
		}
		sends = sends || v.Effect == policy.Send
		if v.About == "" {
			return bad("%s: about is required; an agent and a person both rely on it", v.Name)
		}
		args := map[string]bool{}
		for _, a := range v.Args {
			if !wordRE.MatchString(a.Name) || args[a.Name] {
				return bad("%s: argument name %q is not valid, or is used twice", v.Name, a.Name)
			}
			args[a.Name] = true
		}
		if v.Path == "" {
			continue
		}
		for _, m := range placeholderRE.FindAllStringSubmatch(v.Path, -1) {
			if a, ok := v.arg(m[1]); !ok || a.Payload || a.Optional {
				return bad("%s: path uses {%s}, which must be an argument that is required and carries no content", v.Name, m[1])
			}
		}
		if plain := placeholderRE.ReplaceAllString(v.Path, "x"); !strings.HasPrefix(plain, "/") ||
			strings.ContainsAny(plain, "{}\\") || plain != "/" && filepath.Clean(plain) != plain {
			return bad("%s: path %q must look like /{customer}/{ticket}", v.Name, v.Path)
		}
	}
	if outside && !sends {
		return bad("it lists an address outside the office, but none of its verbs sends; mark the address \"inside\" if it is part of the office")
	}
	return nil
}

// Connector is a declared connector, ready to be used as a broker's tool.
type Connector struct {
	cfg   Config
	slots chan struct{}
}

// Open checks the declarations and that this machine can hold a program to
// them. Each connector's sandbox is set up once, without running the program.
func Open(ctx context.Context, configs []Config) ([]*Connector, error) {
	out, err := Parse(configs)
	if err != nil {
		return nil, err
	}
	for _, c := range out {
		if err := tryOut(ctx, c.cfg); err != nil {
			return nil, fmt.Errorf("connector %q: %w", c.cfg.Name, err)
		}
	}
	return out, nil
}

// Parse checks declarations without starting anything. What it returns can
// say what a call would touch.
func Parse(configs []Config) ([]*Connector, error) {
	var out []*Connector
	names := map[string]bool{}
	for _, c := range configs {
		if err := c.check(); err != nil {
			return nil, err
		}
		if names[c.Name] {
			return nil, fmt.Errorf("connector %q is listed twice", c.Name)
		}
		names[c.Name] = true
		if c.Seconds == 0 {
			c.Seconds = DefaultSeconds
		}
		for i := range c.Verbs {
			if c.Verbs[i].Path == "" {
				c.Verbs[i].Path = "/"
			}
		}
		out = append(out, &Connector{cfg: c, slots: make(chan struct{}, maxRunning)})
	}
	return out, nil
}

// Name returns the connector's name.
func (c *Connector) Name() string { return c.cfg.Name }

// Config returns the declaration.
func (c *Connector) Config() Config { return c.cfg }

func (c *Connector) verb(name string) (Verb, error) {
	for _, v := range c.cfg.Verbs {
		if v.Name == name {
			return v, nil
		}
	}
	return Verb{}, fmt.Errorf("%s has no verb %q", c.cfg.Name, name)
}

// Describe says what a call would touch. All of it comes from the
// declaration and the arguments; the program is not involved.
func (c *Connector) Describe(verb string, args map[string]any) (broker.Action, error) {
	v, err := c.verb(verb)
	if err != nil {
		return broker.Action{}, err
	}
	for name := range args {
		if _, ok := v.arg(name); !ok {
			return broker.Action{}, fmt.Errorf("%s has no argument called %q", verb, name)
		}
	}
	act := broker.Action{Effect: v.Effect, Ask: v.Ask,
		Preview: broker.Preview{Fields: []broker.Field{{Label: "What it does", Value: v.About}}}}
	path := v.Path
	for _, a := range v.Args {
		raw, given := args[a.Name]
		text, isText := raw.(string)
		switch {
		case !given && a.Optional:
			continue
		case !given || isText && text == "" && !a.Optional:
			return broker.Action{}, fmt.Errorf("%s needs %s: %s", verb, a.Name, a.About)
		case !isText || !utf8.ValidString(text):
			return broker.Action{}, fmt.Errorf("%s must be text", a.Name)
		}
		if a.Payload {
			if len(text) > MaxPayload {
				return broker.Action{}, fmt.Errorf("%s is larger than %d bytes", a.Name, MaxPayload)
			}
			act.Payload = append(act.Payload, a.Name)
		} else if len(text) > MaxArgument || strings.IndexFunc(text, unicode.IsControl) >= 0 {
			return broker.Action{}, fmt.Errorf("%s must be one line of at most %d bytes", a.Name, MaxArgument)
		}
		if hole := "{" + a.Name + "}"; strings.Contains(v.Path, hole) {
			// One argument fills one step of the path. If it could hold a
			// slash, a grant on one customer would reach another.
			if strings.ContainsAny(text, `/\{}`) || text == "." || text == ".." {
				return broker.Action{}, fmt.Errorf("%s names one thing, so it cannot be %q", a.Name, text)
			}
			path = strings.ReplaceAll(path, hole, text)
		}
		act.Preview.Fields = append(act.Preview.Fields, broker.Field{Label: a.Name, Value: text})
	}
	act.Resource = c.cfg.Name + ":" + path
	act.Preview.Title = c.cfg.Name + ": " + verb + " " + path
	if v.Effect == policy.Send {
		var to []string
		for _, d := range c.cfg.Connect {
			if !d.Inside {
				to = append(to, d.Address)
			}
		}
		if len(to) > 0 {
			act.Preview.Fields = append(act.Preview.Fields, broker.Field{Label: "Can reach", Value: strings.Join(to, ", ")})
		}
	}
	return act, nil
}

// request is what a connector reads on its standard input.
type request struct {
	Verb string         `json:"verb"`
	Args map[string]any `json:"args"`
}

// answer is what it writes on its standard output: one or the other.
type answer struct {
	Text  *string `json:"text"`
	Error *string `json:"error"`
}

// Execute runs the program for one call.
func (c *Connector) Execute(ctx context.Context, verb string, args map[string]any) (broker.Result, error) {
	v, err := c.verb(verb)
	if err != nil {
		return broker.Result{}, err
	}
	act, err := c.Describe(verb, args)
	if err != nil {
		return broker.Result{}, err
	}
	if args == nil {
		args = map[string]any{}
	}
	input, err := json.Marshal(request{verb, args})
	if err != nil {
		return broker.Result{}, err
	}
	select {
	case c.slots <- struct{}{}:
		defer func() { <-c.slots }()
	case <-ctx.Done():
		return broker.Result{}, errors.New("gave up waiting for the connector's earlier calls to finish")
	}
	// Once started, a call runs to its end or its time limit. A caller that
	// goes away must not cut something off half done.
	runCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Duration(c.cfg.Seconds)*time.Second)
	defer cancel()
	out, err := run(runCtx, c.cfg, v.Effect, input)
	unknown := ""
	if v.Effect != policy.Read {
		unknown = "; whether it had done anything by then is not known"
	}
	switch {
	case errors.Is(err, errTooMuch):
		return broker.Result{}, fmt.Errorf("the connector returned more than %d bytes and was stopped%s", MaxResult, unknown)
	case runCtx.Err() != nil:
		return broker.Result{}, fmt.Errorf("the connector did not finish within %d seconds and was stopped%s", c.cfg.Seconds, unknown)
	case err != nil:
		return broker.Result{}, err
	}
	var a answer
	dec := json.NewDecoder(strings.NewReader(string(out.stdout)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil || dec.More() || (a.Text == nil) == (a.Error == nil) {
		text := "the connector gave no answer that could be read"
		if out.exit != "" {
			text += "; it stopped with " + out.exit
		}
		if s := strings.TrimSpace(string(out.stderr)); s != "" {
			text += "; it said: " + s
		}
		return broker.Result{}, broker.ContentError(text + unknown)
	}
	if a.Error != nil {
		return broker.Result{}, broker.ContentError("the connector reported: " + *a.Error)
	}
	res := broker.Result{Output: map[string]any{"bytes": len(*a.Text)}, Untrusted: map[string]any{"text": *a.Text},
		Summary: verb + " " + act.Resource}
	if out.refused > 0 {
		// A program that tries addresses it was not given is worth a look.
		// The addresses themselves are its own words, so they are only counted.
		res.Summary += fmt.Sprintf("; connections it asked for and was refused: %d", out.refused)
	}
	if v.Effect == policy.Read {
		res.Sources = []receipt.Source{{Ref: act.Resource, Digest: journal.Digest([]byte(*a.Text))}}
	} else {
		res.Outputs = []receipt.Source{{Ref: act.Resource, Digest: journal.Digest(input)}}
	}
	return res, nil
}

// outcome is what came of running a program once.
type outcome struct {
	stdout, stderr []byte
	exit           string // empty when it exited normally
	refused        int    // connections it asked for and did not get
}

var errTooMuch = errors.New("too much output")

// reach lists the addresses a verb with this effect may be connected to.
func (c Config) reach(e policy.Effect) []string {
	var out []string
	for _, d := range c.Connect {
		if (d.Inside || e == policy.Send) && !slices.Contains(out, d.Address) {
			out = append(out, d.Address)
		}
	}
	return out
}
