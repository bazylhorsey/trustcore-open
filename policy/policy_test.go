// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"strings"
	"testing"

	"github.com/bazylhorsey/trustcore-open/label"
	"github.com/bazylhorsey/trustcore-open/token"
)

var (
	scope     = token.NewScope("mail:send", []string{"send"}, false, nil)
	untrusted = label.Label{Trust: label.Untrusted, Source: "mail:inbox/msg_7#body", Kind: label.Content, Sensitivity: label.Normal}
	sender    = label.Label{Trust: label.Untrusted, Source: "mail:inbox/msg_3#from", Kind: label.Sender, Sensitivity: label.Normal}
)

func send(labels map[string]label.Label) Request {
	return Request{Tool: "mail", Verb: "send", Resource: "mail:send", Effect: Send, Scope: &scope,
		Labels: labels, Payload: []string{"subject", "body", "attachments"}}
}

func TestNoGrantIsRefused(t *testing.T) {
	q := send(map[string]label.Label{"to": label.Plan})
	q.Scope, q.NoScope = nil, "this task has no grant to send mail:send"
	v := Rules.Evaluate(Default(), q)
	if v.Allow || !strings.Contains(v.Reason(), "no grant to send") {
		t.Fatalf("%+v", v)
	}
}

func TestContentCannotChooseTheRecipient(t *testing.T) {
	v := Default().Evaluate(send(map[string]label.Label{"to": untrusted, "body": untrusted}))
	if v.Allow || !strings.Contains(v.Reason(), "'to' came from untrusted content") {
		t.Fatalf("%+v", v)
	}
	if strings.Contains(v.Reason(), "'body'") {
		t.Fatalf("payload argument was treated as routing: %s", v.Reason())
	}
}

func TestUndeclaredArgumentOnASendIsTreatedAsRouting(t *testing.T) {
	// "target" is not in the default routing list and not declared as payload.
	v := Default().Evaluate(send(map[string]label.Label{"target": untrusted}))
	if v.Allow || !strings.Contains(v.Reason(), "'target' came from untrusted content") {
		t.Fatalf("%+v", v)
	}
}

func TestSendAlwaysAsksAPerson(t *testing.T) {
	v := Default().Evaluate(send(map[string]label.Label{"to": label.Plan, "body": untrusted}))
	if !v.Allow || !v.NeedsApproval || !strings.Contains(v.Reason(), "outside the office") {
		t.Fatalf("%+v", v)
	}
}

func TestReplyToSenderAsks(t *testing.T) {
	v := Default().Evaluate(send(map[string]label.Label{"to": sender}))
	if !v.Allow || !v.NeedsApproval || !strings.Contains(v.Reason(), "sender of a message") {
		t.Fatalf("%+v", v)
	}
}

func TestReadWithinGrantRuns(t *testing.T) {
	s := token.NewScope("files:/Notes", []string{"read"}, false, nil)
	v := Default().Evaluate(Request{Tool: "files", Verb: "read", Resource: "files:/Notes/a.md", Effect: Read, Scope: &s,
		Labels: map[string]label.Label{"path": label.Plan}})
	if !v.Allow || v.NeedsApproval {
		t.Fatalf("%+v", v)
	}
}

func TestRoutingNamesApplyToEveryEffect(t *testing.T) {
	s := token.NewScope("calendar:today", []string{"invite"}, false, nil)
	v := Default().Evaluate(Request{Tool: "calendar", Verb: "invite", Resource: "calendar:today", Effect: Write, Scope: &s,
		Labels: map[string]label.Label{"attendees": untrusted}})
	if v.Allow {
		t.Fatalf("%+v", v)
	}
}

func TestMissingImplicitGrantAndUnknownEffect(t *testing.T) {
	q := send(map[string]label.Label{"to": label.Plan})
	q.Missing = []string{"this task has no grant to read files:/Legal/contracts.md"}
	if v := Default().Evaluate(q); v.Allow || !strings.Contains(v.Reason(), "files:/Legal/contracts.md") {
		t.Fatalf("%+v", v)
	}
	q = send(nil)
	q.Effect = ""
	if v := Default().Evaluate(q); v.Allow {
		t.Fatalf("unknown effect allowed: %+v", v)
	}
}

func TestScopeAndToolCanDemandApproval(t *testing.T) {
	s := token.NewScope("calendar:event/evt_1", []string{"move"}, true, nil)
	v := Default().Evaluate(Request{Verb: "move", Resource: "calendar:event/evt_1", Effect: Write, Scope: &s, ToolAsk: "moving a meeting notifies its guests"})
	if !v.Allow || !v.NeedsApproval || len(v.Reasons) != 2 {
		t.Fatalf("%+v", v)
	}
}

func TestAPlanThatFixesOneDestinationFixesAllOfThem(t *testing.T) {
	fixed := token.NewScope("mail:send", []string{"send"}, false, map[string][]string{"to": {"billing@vendor.example"}})
	q := send(map[string]label.Label{"to": label.Plan, "cc": label.Plan, "body": label.Plan})
	q.Scope = &fixed
	q.Args = map[string]any{"to": "billing@vendor.example", "cc": "someone@else.example", "body": "hello"}
	v := Default().Evaluate(q)
	if v.Allow || !strings.Contains(v.Reason(), "'cc' is not part of it") {
		t.Fatalf("an extra destination slipped past a fixed grant: %+v", v)
	}

	// An empty cc is the same as no cc.
	for _, none := range []any{nil, "", []any{}, []string{}} {
		q.Args["cc"] = none
		if v := Default().Evaluate(q); !v.Allow || !v.NeedsApproval {
			t.Fatalf("cc=%#v: %+v", none, v)
		}
	}

	// A grant that fixes both lets both through, to a person.
	both := token.NewScope("mail:send", []string{"send"}, false,
		map[string][]string{"to": {"billing@vendor.example"}, "cc": {"partner@office.example"}})
	q.Scope = &both
	q.Args["cc"] = "partner@office.example"
	if v := Default().Evaluate(q); !v.Allow || !v.NeedsApproval {
		t.Fatalf("%+v", v)
	}

	// A grant with no destination fixed is not affected: the cc goes to a person.
	q.Scope = &scope
	if v := Default().Evaluate(q); !v.Allow || !v.NeedsApproval {
		t.Fatalf("%+v", v)
	}

	// Arguments that do not decide a destination are not affected either.
	q.Scope = &fixed
	q.Args = map[string]any{"to": "billing@vendor.example", "attachments": []any{"/Notes/a.md"}}
	q.Labels = map[string]label.Label{"to": label.Plan, "attachments": label.Plan}
	if v := Default().Evaluate(q); !v.Allow {
		t.Fatalf("%+v", v)
	}
}

func TestChoosePicksTheScopeThatFits(t *testing.T) {
	r := Default()
	toOnly := token.NewScope("mail:send", []string{"send"}, false, map[string][]string{"to": {"a@x.example"}})
	toAndCc := token.NewScope("mail:send", []string{"send"}, true, map[string][]string{"to": {"a@x.example"}, "cc": {"b@x.example"}})
	open := token.NewScope("mail:send", []string{"send"}, true, nil)

	withCc := map[string]any{"to": "a@x.example", "cc": "b@x.example", "body": "hello"}
	if got := r.Unfixed(&toOnly, withCc); len(got) != 1 || got[0] != "cc" {
		t.Fatalf("Unfixed: %v", got)
	}
	if got := r.Unfixed(&toAndCc, withCc); got != nil {
		t.Fatalf("Unfixed: %v", got)
	}
	if got := r.Unfixed(&open, withCc); got != nil {
		t.Fatalf("a scope that fixes nothing leaves nothing open: %v", got)
	}
	if got := r.Unfixed(nil, withCc); got != nil {
		t.Fatalf("Unfixed(nil): %v", got)
	}

	// With a cc, the scope that names the cc is the one that fits, wherever it is listed.
	for _, scopes := range [][]*token.Scope{{&toOnly, &toAndCc}, {&toAndCc, &toOnly}} {
		if got := r.Choose(scopes, withCc); got != &toAndCc {
			t.Fatalf("chose %+v", got)
		}
	}
	// Without one, both fit, and the one that does not ask first is preferred.
	plain := map[string]any{"to": "a@x.example", "body": "hello"}
	for _, scopes := range [][]*token.Scope{{&toOnly, &toAndCc}, {&toAndCc, &toOnly}} {
		if got := r.Choose(scopes, plain); got != &toOnly {
			t.Fatalf("chose %+v", got)
		}
	}
	// If nothing fits, the first is returned so that Evaluate can explain the refusal.
	other := map[string]any{"to": "a@x.example", "bcc": "c@x.example"}
	got := r.Choose([]*token.Scope{&toOnly, &toAndCc}, other)
	if got != &toOnly {
		t.Fatalf("chose %+v", got)
	}
	q := send(map[string]label.Label{"to": label.Plan, "bcc": label.Plan})
	q.Scope, q.Args = got, other
	if v := r.Evaluate(q); v.Allow || !strings.Contains(v.Reason(), "'bcc' is not part of it") {
		t.Fatalf("%+v", v)
	}
	if r.Choose(nil, plain) != nil {
		t.Fatal("chose a scope from none")
	}
}

func TestTightenNeverLoosens(t *testing.T) {
	allow := Verdict{Allow: true, Reasons: []string{"within this task's grant"}}
	ask := Verdict{Allow: true, NeedsApproval: true, Reasons: []string{"this sends something outside the office"}}
	deny := Verdict{Allow: false, Reasons: []string{"no grant"}}
	extraAsk := Verdict{Allow: true, NeedsApproval: true, Reasons: []string{"office rule: partners approve anything to opposing counsel"}}
	extraDeny := Verdict{Allow: false, Reasons: []string{"office rule: nothing goes to personal addresses"}}

	// An additional rule can never turn a refusal or a wait into a run.
	for _, more := range []Verdict{allow, ask, deny, extraAsk, extraDeny, {}} {
		if got := Tighten(deny, more); got.Allow || got.Reason() != "no grant" {
			t.Fatalf("a refusal was changed by %+v: %+v", more, got)
		}
		if got := Tighten(ask, more); got.Allow && !got.NeedsApproval {
			t.Fatalf("a wait was turned into a run by %+v: %+v", more, got)
		}
	}
	if got := Tighten(allow, allow); !got.Allow || got.NeedsApproval {
		t.Fatalf("%+v", got)
	}
	if got := Tighten(allow, extraAsk); !got.Allow || !got.NeedsApproval || !strings.Contains(got.Reason(), "opposing counsel") {
		t.Fatalf("%+v", got)
	}
	if got := Tighten(ask, extraAsk); !strings.Contains(got.Reason(), "outside the office") || !strings.Contains(got.Reason(), "opposing counsel") {
		t.Fatalf("%+v", got)
	}
	if got := Tighten(allow, extraDeny); got.Allow || !strings.Contains(got.Reason(), "personal addresses") {
		t.Fatalf("%+v", got)
	}
	// A careless additional rule that returns nothing at all refuses, with a reason.
	if got := Tighten(allow, Verdict{}); got.Allow || got.Reason() == "" {
		t.Fatalf("%+v", got)
	}
}
