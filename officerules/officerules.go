// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

// Package officerules lets an office add rules of its own to the broker,
// written in Cedar (https://www.cedarpolicy.com), a small language for
// saying who may do what.
//
// The rules can only take away. What an agent may do is decided by the grant
// a person approved and by the broker's built-in rules; a rule here refuses
// something those would have let through, or makes it wait for a person:
//
//	@refuse("Payroll is not for agents")
//	forbid (principal, action, resource in Resource::"files:/finance/payroll");
//
//	@ask("Someone reads what is written to the website folder")
//	forbid (principal, action in Action::"write", resource in Resource::"files:/website");
//
// Cedar's other kind of statement, "permit", is refused when the file is
// read, so a rule cannot look as if it opened something. A rule that cannot
// be worked out for a call refuses the call.
//
// A rule that never applies is the danger in a list of things to refuse: a
// misspelled name fails open and says nothing. Parse therefore refuses
// anything that could never match on any machine, and Notes lists what
// matches nothing on this one.
//
// Rules implements policy.Evaluator, for broker.Config.Extra. See
// docs/office-rules.md for the language as it is used here.
package officerules

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/cedar-policy/cedar-go"

	"github.com/bazylhorsey/trustcore-open/journal"
	"github.com/bazylhorsey/trustcore-open/policy"
)

// Limits on a rules file.
const (
	MaxFile  = 64 << 10
	MaxRules = 200
	maxText  = 200 // characters in a reason or an id
)

// The types of thing a rule can speak about, by Cedar's name for each.
const (
	person   = "Person"
	action   = "Action"
	resource = "Resource"
)

// Rule is one rule of the file.
type Rule struct {
	Number int    // its place in the file, from 1
	Line   int    // the line it starts on
	ID     string // its @id, if it has one
	Ask    bool   // it makes a call wait for a person; otherwise it refuses
	Reason string // why, in the office's own words

	policy *cedar.Policy
	names  named
}

// String names the rule for a person: its id if it has one, else its number.
func (r *Rule) String() string {
	if r.ID != "" {
		return strconv.Quote(r.ID)
	}
	return strconv.Itoa(r.Number)
}

// Resources returns the resources the rule names.
func (r *Rule) Resources() []string { return slices.Clone(r.names.resources) }

// Rules is a set of office rules. It is safe for concurrent use.
type Rules struct {
	list   []*Rule
	digest string
}

// Parse reads a rules file.
func Parse(text []byte) (*Rules, error) {
	if len(text) > MaxFile {
		return nil, fmt.Errorf("the rules are larger than %d bytes", MaxFile)
	}
	if !utf8.Valid(text) {
		return nil, errors.New("the rules are not UTF-8 text")
	}
	parsed, err := cedar.NewPolicyListFromBytes("rules", text)
	if err != nil {
		return nil, err
	}
	switch {
	case len(parsed) == 0:
		return nil, errors.New("there are no rules in it")
	case len(parsed) > MaxRules:
		return nil, fmt.Errorf("there are more than %d rules in it", MaxRules)
	}
	out := &Rules{digest: journal.Digest(text)}
	ids := map[string]bool{}
	for i, p := range parsed {
		r := &Rule{Number: i + 1, Line: p.Position().Line, policy: p}
		if err := r.read(); err != nil {
			return nil, fmt.Errorf("rule %d, on line %d: %w", r.Number, r.Line, err)
		}
		if r.ID != "" && ids[r.ID] {
			return nil, fmt.Errorf("rule %d, on line %d: another rule has the id %q", r.Number, r.Line, r.ID)
		}
		ids[r.ID] = true
		out.list = append(out.list, r)
	}
	return out, nil
}

// read takes in what the rule says about itself and checks what it names.
func (r *Rule) read() error {
	if r.policy.Effect() != cedar.Forbid {
		return errors.New(`"permit" has no use here: a person's grant decides what is allowed, and a rule can only refuse or ask. Write "forbid"`)
	}
	refuse, ask := false, false
	notes := r.policy.Annotations()
	for _, key := range slices.Sorted(maps.Keys(notes)) {
		text := strings.TrimSpace(string(notes[key]))
		if text == "" || utf8.RuneCountInString(text) > maxText || strings.IndexFunc(text, func(c rune) bool { return !unicode.IsPrint(c) }) >= 0 {
			return fmt.Errorf("the text of @%s must be one line of 1 to %d characters", key, maxText)
		}
		switch key {
		case "refuse":
			refuse, r.Reason = true, text
		case "ask":
			ask, r.Reason = true, text
		case "id":
			r.ID = text
		default:
			return fmt.Errorf("@%s means nothing here; a rule can have @refuse or @ask, and @id", key)
		}
	}
	if refuse == ask {
		return errors.New(`say what it does and why, with either @refuse("why") or @ask("why") above it`)
	}
	r.Ask = ask

	raw, err := r.policy.MarshalJSON()
	if err != nil {
		return err
	}
	r.names, err = readNames(raw)
	return err
}

// Digest identifies the file, byte for byte. It belongs in the log and on
// receipts: see receipt.Release.Policy.
func (r *Rules) Digest() string { return r.digest }

// List returns the rules in the order of the file.
func (r *Rules) List() []*Rule { return slices.Clone(r.list) }

// Finding is one rule that applies to a call, or that could not be worked
// out for it.
type Finding struct {
	Rule *Rule
	Err  error // why it could not be worked out. It may quote the call's arguments.
}

// Evaluate judges one call. It implements policy.Evaluator.
func (r *Rules) Evaluate(q policy.Request) policy.Verdict {
	v := policy.Verdict{Allow: true}
	found, err := r.Judge(q)
	if err != nil {
		return policy.Verdict{Reasons: []string{"the office's rules could not be applied to this call, so it is refused"}}
	}
	for _, f := range found {
		switch {
		case f.Err != nil:
			// The error is not repeated: it can hold content, and this is logged.
			v.Allow = false
			v.Reasons = append(v.Reasons, fmt.Sprintf("office rule %s could not be worked out for this call, so it is refused", f.Rule))
		case f.Rule.Ask:
			v.NeedsApproval = true
			v.Reasons = append(v.Reasons, "office rule: "+f.Rule.Reason)
		default:
			v.Allow = false
			v.Reasons = append(v.Reasons, "office rule: "+f.Rule.Reason)
		}
	}
	return v
}

// Judge returns the rules that have something to say about a call, in the
// order of the file. An error means the call could not be put to them at all.
//
// A call is judged on everything it touches. Exporting a file is a call on
// the outbound queue and also a read of the file, so a rule about either one
// applies.
func (r *Rules) Judge(q policy.Request) ([]Finding, error) {
	about, err := questions(q)
	if err != nil {
		return nil, err
	}
	var out []Finding
	for _, rule := range r.list {
		f := Finding{Rule: rule}
		applies := false
		for _, one := range about {
			_, diag := cedar.Authorize(only{rule.policy}, one.entities, one.request)
			applies = applies || len(diag.Reasons) > 0
			if len(diag.Errors) > 0 && f.Err == nil {
				f.Err = errors.New(diag.Errors[0].Message)
			}
		}
		if applies || f.Err != nil {
			out = append(out, f)
		}
	}
	return out, nil
}

// only is a policy set with one policy in it.
type only struct{ p *cedar.Policy }

func (o only) All() iter.Seq2[cedar.PolicyID, *cedar.Policy] {
	return func(yield func(cedar.PolicyID, *cedar.Policy) bool) { yield("", o.p) }
}

// question is one thing a call touches, as Cedar is asked about it.
type question struct {
	entities cedar.EntityMap
	request  cedar.Request
}

func questions(q policy.Request) ([]question, error) {
	args, err := arguments(q.Args)
	if err != nil {
		return nil, err
	}
	var untrusted []cedar.Value
	for name, l := range q.Labels {
		if l.IsUntrusted() {
			untrusted = append(untrusted, cedar.String(name))
		}
	}
	ask := func(tool, verb, res string, groups ...policy.Effect) question {
		facts := cedar.RecordMap{
			"tool": cedar.String(tool), "verb": cedar.String(verb), "resource": cedar.String(canon(res)),
			"args": args, "from_content": cedar.NewSet(untrusted...),
		}
		if !q.Time.IsZero() {
			facts["now"] = cedar.NewDatetime(q.Time)
			facts["hour"] = cedar.Long(q.Time.Hour())
			facts["weekday"] = cedar.String(strings.ToLower(q.Time.Weekday().String()))
		}
		entities := cedar.EntityMap{}
		add := func(id cedar.EntityUID, parents ...cedar.EntityUID) {
			entities[id] = cedar.Entity{UID: id, Parents: cedar.NewEntityUIDSet(parents...)}
		}
		who := cedar.NewEntityUID(person, cedar.String(q.Who))
		add(who)
		act := cedar.NewEntityUID(action, cedar.String(tool+"."+verb))
		var in []cedar.EntityUID
		for _, g := range groups {
			in = append(in, cedar.NewEntityUID(action, cedar.String(g)))
		}
		add(act, in...)
		var on []cedar.EntityUID
		for _, name := range within(res) {
			on = append(on, cedar.NewEntityUID(resource, cedar.String(name)))
		}
		add(on[0], on[1:]...)
		return question{entities, cedar.Request{Principal: who, Action: act, Resource: on[0], Context: cedar.NewRecord(facts)}}
	}
	out := []question{ask(q.Tool, q.Verb, q.Resource, q.Effect)}
	for _, a := range q.Also {
		// What else a call touches has no tool of its own. It is judged as
		// the read it is, by the tool of that kind of thing, and as part of
		// what the call does: exporting a file is reading it and sending it.
		groups := []policy.Effect{q.Effect}
		if a.Verb != q.Verb {
			groups = append(groups, policy.Read)
		}
		kind, _, _ := strings.Cut(a.Resource, ":")
		out = append(out, ask(kind, a.Verb, a.Resource, groups...))
	}
	return out, nil
}

// canon writes a resource one way, whatever slashes surround its path.
func canon(res string) string {
	kind, path, _ := strings.Cut(res, ":")
	lead := ""
	if strings.HasPrefix(path, "/") {
		lead = "/"
	}
	return kind + ":" + lead + strings.Trim(path, "/")
}

// within lists the resource and everything it is in, nearest first. A name
// is in this list exactly when a grant on that name would cover the resource
// (token.Covers), so a rule and a grant mean the same thing by it.
func within(res string) []string {
	res = canon(res)
	out := []string{res}
	kind, path, _ := strings.Cut(res, ":")
	for {
		i := strings.LastIndexByte(path, '/')
		if i <= 0 {
			break
		}
		path = path[:i]
		out = append(out, kind+":"+path)
	}
	for _, all := range []string{kind + ":/", kind + ":"} {
		if res != all {
			out = append(out, all)
		}
	}
	return out
}

// arguments turns a call's arguments into a Cedar record. They pass through
// JSON first, which is the form agents send them in.
func arguments(args map[string]any) (cedar.Record, error) {
	raw, err := json.Marshal(args)
	if err != nil {
		return cedar.Record{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var plain map[string]any
	if err := dec.Decode(&plain); err != nil {
		return cedar.Record{}, err
	}
	rec, _ := value(plain).(cedar.Record)
	return rec, nil
}

// value turns a JSON value into a Cedar one, or nil for null, which Cedar
// does not have: an argument that is null is an argument that is not there.
func value(v any) cedar.Value {
	switch x := v.(type) {
	case bool:
		return cedar.Boolean(x)
	case string:
		return cedar.String(x)
	case json.Number:
		if n, err := x.Int64(); err == nil {
			return cedar.Long(n)
		}
		if d, err := cedar.ParseDecimal(x.String()); err == nil {
			return d
		}
		// Cedar has no other numbers. As text it can still be seen to be
		// there, and comparing it with a number is an error, which refuses.
		return cedar.String(x.String())
	case []any:
		var list []cedar.Value
		for _, e := range x {
			if c := value(e); c != nil {
				list = append(list, c)
			}
		}
		return cedar.NewSet(list...)
	case map[string]any:
		rec := cedar.RecordMap{}
		for k, e := range x {
			if c := value(e); c != nil {
				rec[cedar.String(k)] = c
			}
		}
		return cedar.NewRecord(rec)
	}
	return nil
}
