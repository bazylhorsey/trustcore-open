// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

// Package policy decides what happens to one requested action: run it, ask a
// person first, or refuse. The rules are deterministic. No model is consulted
// and nothing a model writes can change them.
//
// The default rules are the ones the whole design rests on:
//
//  1. An action runs only inside a grant a person approved for this task.
//  2. Content never chooses where things go. If an argument that decides a
//     destination came from untrusted content, the action is refused.
//  3. Anything that sends data outside the office waits for a person.
//
// One smaller rule supports the second: when a grant fixes one destination
// argument (say, who an email may go to), every destination argument the plan
// did not fix is refused.
//
// These rules are a floor. A broker can be given additional rules, but they
// are combined with Tighten and can only refuse more or ask more.
package policy

import (
	"fmt"
	"sort"
	"time"

	"github.com/bazylhorsey/trustcore-open/label"
	"github.com/bazylhorsey/trustcore-open/token"
)

// Effect says what kind of change an action makes. Tools declare it per verb.
type Effect string

// The three effects, from least to most consequential.
const (
	Read  Effect = "read"  // looks at something; changes nothing
	Write Effect = "write" // changes something that stays inside the office
	Send  Effect = "send"  // sends something outside the office
)

// Valid reports whether e is one of the known effects.
func (e Effect) Valid() bool { return e == Read || e == Write || e == Send }

// Access names one thing an action touches.
type Access struct {
	Resource string
	Verb     string
}

// Request is everything the policy may look at for one action.
type Request struct {
	Who  string    // the person the task runs for
	Time time.Time // when the policy is asked

	Tool     string
	Verb     string
	Resource string
	Effect   Effect
	Args     map[string]any
	Labels   map[string]label.Label

	// Also lists what else the action touches. Attaching a file to an email
	// is also a read of that file.
	Also []Access

	// Scope is the grant that covers the action, or nil. NoScope says why not.
	Scope   *token.Scope
	NoScope string

	// Missing lists things the action touches implicitly that the task has no
	// grant for (for example a file that would be attached to an email).
	Missing []string

	// Payload names the arguments that carry content rather than a destination.
	// For a Send, every other argument is treated as deciding where data goes.
	Payload []string

	// ToolAsk is set when the tool itself says this call must ask a person first.
	ToolAsk string
}

// Verdict is the policy's answer.
type Verdict struct {
	Allow         bool
	NeedsApproval bool
	Reasons       []string // in plain words; shown to people and written to the log
}

// Reason joins the reasons into one line.
func (v Verdict) Reason() string {
	out := ""
	for i, r := range v.Reasons {
		if i > 0 {
			out += "; "
		}
		out += r
	}
	return out
}

// Evaluator is implemented by anything that can judge a Request.
type Evaluator interface {
	Evaluate(Request) Verdict
}

// Rules is the built-in deterministic policy.
type Rules struct {
	// RoutingArgs are argument names that decide where something goes, for
	// actions of any effect. Untrusted content must never supply them.
	RoutingArgs []string
}

// Default returns the standard rules.
func Default() Rules {
	return Rules{RoutingArgs: []string{
		"to", "cc", "bcc", "recipient", "recipients", "attendees", "share_with",
		"url", "host", "endpoint", "webhook", "destination",
	}}
}

func has(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// Evaluate applies the rules to one request.
func (r Rules) Evaluate(q Request) Verdict {
	var blocked, ask []string

	if !q.Effect.Valid() {
		blocked = append(blocked, fmt.Sprintf("the tool did not say what %s does, so it is refused", q.Verb))
	}
	if q.Scope == nil {
		reason := q.NoScope
		if reason == "" {
			reason = fmt.Sprintf("this task has no grant to %s %s", q.Verb, q.Resource)
		}
		blocked = append(blocked, reason)
	}
	blocked = append(blocked, q.Missing...)

	// Walk arguments in a fixed order so reasons are stable.
	names := make([]string, 0, len(q.Labels))
	for name := range q.Labels {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		l := q.Labels[name]
		if !l.IsUntrusted() {
			continue
		}
		routes := has(r.RoutingArgs, name) || (q.Effect == Send && !has(q.Payload, name))
		if !routes {
			continue
		}
		if l.Kind == label.Sender {
			// Replying to a message's own sender is allowed, but a person decides.
			ask = append(ask, fmt.Sprintf("'%s' is the sender of a message the task read", name))
			continue
		}
		blocked = append(blocked, fmt.Sprintf(
			"'%s' came from untrusted content (%s); content can't choose where things go", name, l.Source))
	}

	// A plan that fixes one destination fixes all of them. If the grant says
	// who an email may go to, a cc the plan never mentioned is refused rather
	// than left for the approval screen to catch.
	for _, name := range r.Unfixed(q.Scope, q.Args) {
		blocked = append(blocked, fmt.Sprintf(
			"the approved plan fixes where this may go, and '%s' is not part of it", name))
	}

	if len(blocked) > 0 {
		return Verdict{Allow: false, Reasons: blocked}
	}

	if q.Effect == Send {
		ask = append(ask, "this sends something outside the office")
	}
	if q.Scope.Approval {
		ask = append(ask, "the approved plan says this step asks a person first")
	}
	if q.ToolAsk != "" {
		ask = append(ask, q.ToolAsk)
	}
	if len(ask) > 0 {
		return Verdict{Allow: true, NeedsApproval: true, Reasons: dedupe(ask)}
	}
	return Verdict{Allow: true, Reasons: []string{"within this task's grant"}}
}

// Tighten combines the verdict of the built-in rules with the verdict of an
// additional set. The result is never more permissive than base: a call runs
// only if both allow it, and waits for a person if either asks.
func Tighten(base, more Verdict) Verdict {
	if !base.Allow {
		return base
	}
	if !more.Allow {
		reasons := more.Reasons
		if len(reasons) == 0 {
			reasons = []string{"refused by an additional rule"}
		}
		return Verdict{Allow: false, Reasons: reasons}
	}
	if !base.NeedsApproval && !more.NeedsApproval {
		return base
	}
	out := Verdict{Allow: true, NeedsApproval: true}
	if base.NeedsApproval {
		out.Reasons = append(out.Reasons, base.Reasons...)
	}
	if more.NeedsApproval {
		out.Reasons = append(out.Reasons, more.Reasons...)
	}
	if len(out.Reasons) == 0 {
		out.Reasons = []string{"an additional rule asks a person first"}
	}
	out.Reasons = dedupe(out.Reasons)
	return out
}

// Unfixed lists the destination arguments a call uses that a scope leaves
// open although it pins down others. A scope that pins down no destination
// leaves none open in this sense, and neither does a nil scope.
func (r Rules) Unfixed(s *token.Scope, args map[string]any) []string {
	if s == nil || !r.fixesRouting(s) {
		return nil
	}
	names := make([]string, 0, len(args))
	for name := range args {
		names = append(names, name)
	}
	sort.Strings(names)
	var open []string
	for _, name := range names {
		if !has(r.RoutingArgs, name) || empty(args[name]) {
			continue
		}
		if _, fixed := s.Constraints[name]; !fixed {
			open = append(open, name)
		}
	}
	return open
}

// Choose picks the scope a call is judged under, from the scopes of the grant
// that cover it (token.Grant.Matching). It takes one that pins down every
// destination the call uses, if there is one, and among those prefers one
// that does not ask a person first. The order a plan lists its scopes in
// therefore does not matter. If every scope leaves a destination open, the
// first is returned, and Evaluate refuses the call and says why.
func (r Rules) Choose(scopes []*token.Scope, args map[string]any) *token.Scope {
	var best *token.Scope
	for _, s := range scopes {
		if len(r.Unfixed(s, args)) > 0 {
			continue
		}
		if best == nil || (best.Approval && !s.Approval) {
			best = s
		}
	}
	if best == nil && len(scopes) > 0 {
		best = scopes[0]
	}
	return best
}

// fixesRouting reports whether a grant pins down any argument that decides a destination.
func (r Rules) fixesRouting(s *token.Scope) bool {
	for name := range s.Constraints {
		if has(r.RoutingArgs, name) {
			return true
		}
	}
	return false
}

// empty reports whether an argument was given no value.
func empty(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return x == ""
	case []any:
		return len(x) == 0
	case []string:
		return len(x) == 0
	}
	return false
}

func dedupe(in []string) []string {
	var out []string
	for _, s := range in {
		if !has(out, s) {
			out = append(out, s)
		}
	}
	return out
}
