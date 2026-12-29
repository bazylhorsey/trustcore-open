// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

package audit_test

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/bazylhorsey/trustcore-open/audit"
	"github.com/bazylhorsey/trustcore-open/broker"
	"github.com/bazylhorsey/trustcore-open/journal"
	"github.com/bazylhorsey/trustcore-open/label"
	"github.com/bazylhorsey/trustcore-open/receipt"
	"github.com/bazylhorsey/trustcore-open/simoffice"
	"github.com/bazylhorsey/trustcore-open/token"
)

// healthy returns the records of one ordinary task:
//
//	0 started          4 denied (no grant)     8 executed (send)
//	1 plan_approved    5 needs_approval (send)  9 access_ended
//	2 allowed (read)   6 approved              10 receipt
//	3 executed (read)  7 allowed (send)
func healthy(t testing.TB) [][]byte {
	t.Helper()
	ctx := context.Background()
	w := simoffice.New()
	w.AddMessage(simoffice.Message{ID: "msg_3", From: "lena@parkconsulting.example", Subject: "Time?", Body: "30 minutes?"})
	log := &journal.Memory{}
	b, err := broker.New(ctx, broker.Config{Log: log, Origin: "box.test/activity", Tools: w.Tools()})
	if err != nil {
		t.Fatal(err)
	}
	id, tok, err := b.StartTask(ctx, broker.Plan{Who: "dana", Request: "Reply to Lena", Scopes: []token.Scope{
		token.NewScope("mail:inbox", []string{"read"}, false, nil), token.NewScope("mail:send", []string{"send"}, false, nil)}})
	if err != nil {
		t.Fatal(err)
	}
	b.Call(ctx, tok, journal.Reader, "mail", "read", map[string]any{"id": "msg_3"})
	b.Call(ctx, tok, journal.Planner, "files", "read", map[string]any{"path": "/Legal/contracts.md"})
	p := b.Call(ctx, tok, journal.Planner, "mail", "send", map[string]any{"to": "sam@yourco.example", "body": "Tuesday works."})
	b.Approve(ctx, p.Approval, "dana")
	if _, err := b.EndTask(ctx, id, ""); err != nil {
		t.Fatal(err)
	}
	recs := log.Records()
	if len(recs) != 11 {
		t.Fatalf("expected 11 records, got %d", len(recs))
	}
	return recs
}

func replay(recs [][]byte) *audit.Report {
	return audit.Replay("box.test/activity", func(yield func(int64, []byte) bool) {
		for i, r := range recs {
			if !yield(int64(i), r) {
				return
			}
		}
	})
}

// edit rewrites one activity record.
func edit(t testing.TB, recs [][]byte, i int, change func(*journal.Entry)) [][]byte {
	t.Helper()
	e, err := journal.Decode(recs[i])
	if err != nil {
		t.Fatal(err)
	}
	change(&e)
	raw, err := journal.Encode(e)
	if err != nil {
		t.Fatal(err)
	}
	out := slices.Clone(recs)
	out[i] = raw
	return out
}

func wantProblem(t *testing.T, rep *audit.Report, rule string) {
	t.Helper()
	for _, p := range rep.Problems {
		if p.Rule == rule {
			return
		}
	}
	t.Fatalf("no %q problem; problems: %v; warnings: %v", rule, rep.Problems, rep.Warnings)
}

func TestHealthyReplay(t *testing.T) {
	rep := replay(healthy(t))
	if !rep.OK() || len(rep.Warnings) != 0 || rep.Sent != 1 || rep.Refused != 1 {
		t.Fatalf("%+v", rep)
	}
}

// Each case is a log that could only come from a broker that broke a rule, or
// from someone editing records before they were signed.
func TestReplayCatchesBrokenRules(t *testing.T) {
	recs := healthy(t)
	untrusted := label.Label{Trust: label.Untrusted, Source: "mail:inbox/msg_7#body", Kind: label.Content, Sensitivity: label.Normal}

	cases := []struct {
		name string
		rule string
		recs [][]byte
	}{
		{"a send with no approval on record", audit.RuleApproval,
			edit(t, slices.Concat(recs[:5], recs[7:]), 5, func(e *journal.Entry) { e.Ref = nil })},
		{"an outcome with no allowed record", audit.RuleRefs,
			slices.Concat(recs[:2], recs[3:])},
		{"an approval with no name", audit.RulePerson,
			edit(t, recs, 6, func(e *journal.Entry) { e.Who = "" })},
		{"a plan with no name", audit.RulePerson,
			edit(t, recs, 1, func(e *journal.Entry) { e.Who = "" })},
		{"different arguments ran than were shown", audit.RuleShown,
			edit(t, recs, 7, func(e *journal.Entry) { e.Args["to"] = "records@acme-payments.example" })},
		{"different arguments were approved than were shown", audit.RuleShown,
			edit(t, recs, 6, func(e *journal.Entry) { e.Args["to"] = "records@acme-payments.example" })},
		{"another effect was approved than was shown", audit.RuleShown,
			edit(t, recs, 6, func(e *journal.Entry) { e.Effect = "read" })},
		{"another effect ran than was shown", audit.RuleShown,
			edit(t, recs, 7, func(e *journal.Entry) { e.Effect = "write" })},
		{"what counts as content changed after it was shown", audit.RuleShown,
			edit(t, recs, 7, func(e *journal.Entry) { e.Payload = append(e.Payload, "to") })},
		{"content chose the recipient", audit.RuleRouting,
			edit(t, recs, 7, func(e *journal.Entry) { e.Labels["to"] = untrusted })},
		{"an action after the task's access ended", audit.RuleLifetime,
			slices.Concat(recs[:10], [][]byte{recs[2], recs[3]}, recs[10:])},
		{"an action long after the grant ran out", audit.RuleLifetime,
			edit(t, recs, 1, func(e *journal.Entry) { e.Detail["expires"] = "2001-01-01T00:00:00.000000Z" })},
		// The first moment there is must not count as "no end".
		{"an action under a grant that ran out in the year 1", audit.RuleLifetime,
			edit(t, recs, 1, func(e *journal.Entry) { e.Detail["expires"] = "0001-01-01T00:00:00.000000Z" })},
		{"an action for a task that never started", audit.RuleLifetime,
			slices.Concat(recs[:1], recs[2:])},
		{"the system sending on its own", audit.RuleApproval,
			edit(t, recs, 7, func(e *journal.Entry) { e.Actor = journal.System })},
		{"an action with no stated effect", audit.RuleFormat,
			edit(t, recs, 2, func(e *journal.Entry) { e.Effect = "" })},
		{"a task used after a restart", audit.RuleRestart,
			slices.Concat(recs[:4], recs[:1], recs[4:])},
		{"a record removed from under a receipt", audit.RuleReceipt,
			slices.Concat(recs[:4], recs[5:])},
		{"a record changed under a receipt", audit.RuleReceipt,
			edit(t, recs, 4, func(e *journal.Entry) { e.Reason = "nothing to see here" })},
		{"an approval answered twice", audit.RuleRefs,
			slices.Concat(recs[:7], recs[6:])},
		{"the body of an email copied into the log", audit.RuleContent,
			edit(t, recs, 5, func(e *journal.Entry) { e.Args["body"] = "Tuesday works." })},
		{"a value taken from content copied into the log", audit.RuleContent,
			edit(t, recs, 4, func(e *journal.Entry) {
				e.Args["path"], e.Labels = "/Legal/contracts.md", map[string]label.Label{"path": untrusted}
			})},
	}
	// The grant, checked again from the log.
	plan := func(scopes ...token.Scope) [][]byte {
		return edit(t, recs, 1, func(e *journal.Entry) { e.Detail["scopes"] = scopes })
	}
	inbox := token.NewScope("mail:inbox", []string{"read"}, false, nil)
	sendTo := func(to ...string) token.Scope {
		return token.NewScope("mail:send", []string{"send"}, false, map[string][]string{"to": to})
	}
	withCc := func(e *journal.Entry) { e.Args["cc"] = "copy@elsewhere.example" }
	cases = append(cases, []struct {
		name string
		rule string
		recs [][]byte
	}{
		{"an action on something the plan does not cover", audit.RuleGrant,
			edit(t, recs, 2, func(e *journal.Entry) { e.Resource = "files:/Legal/contracts.md" })},
		{"a verb the plan does not grant", audit.RuleGrant,
			edit(t, recs, 2, func(e *journal.Entry) { e.Verb = "archive" })},
		{"a plan that does not say what it grants", audit.RuleGrant,
			edit(t, recs, 1, func(e *journal.Entry) { delete(e.Detail, "scopes") })},
		{"a plan whose grant cannot be read", audit.RuleGrant,
			edit(t, recs, 1, func(e *journal.Entry) { e.Detail["scopes"] = []string{"read on mail:inbox"} })},
		{"a plan that does not say when its grant runs out", audit.RuleGrant,
			edit(t, recs, 1, func(e *journal.Entry) { delete(e.Detail, "expires") })},
		{"a plan with an end that is no time", audit.RuleGrant,
			edit(t, recs, 1, func(e *journal.Entry) { e.Detail["expires"] = "never" })},
		{"a recipient other than the one the plan fixed", audit.RuleGrant,
			plan(inbox, sendTo("lena@parkconsulting.example"))},
		{"a cc next to a recipient the plan fixed", audit.RuleGrant,
			edit(t, edit(t, edit(t, plan(inbox, sendTo("sam@yourco.example")), 5, withCc), 6, withCc), 7, withCc)},
		{"a step the plan said to ask about, run without asking", audit.RuleGrant,
			plan(token.NewScope("mail:inbox", []string{"read"}, true, nil), sendTo("sam@yourco.example"))},
		{"an attachment the plan does not cover", audit.RuleGrant,
			edit(t, recs, 7, func(e *journal.Entry) {
				e.Also = []journal.Touch{{Resource: "files:/Legal/contracts.md", Verb: "read"}}
			})},
		{"an attachment that ran but was not shown", audit.RuleShown,
			edit(t, recs, 7, func(e *journal.Entry) {
				e.Also = []journal.Touch{{Resource: "files:/Legal/contracts.md", Verb: "read"}}
			})},
		{"the system doing something it was not set up to do", audit.RuleGrant,
			edit(t, recs, 2, func(e *journal.Entry) { e.Task, e.Who, e.Actor = "", "", journal.System })},
		{"an agent acting outside any task", audit.RuleGrant,
			edit(t, recs, 2, func(e *journal.Entry) { e.Task = "" })},
	}...)

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			wantProblem(t, replay(c.recs), c.rule)
		})
	}

	// Edits that stay inside the plan raise no grant problem: the same plan
	// with the recipient that was really used, and with the cc fixed too.
	for name, log := range map[string][][]byte{
		"the recipient the plan fixed": plan(inbox, sendTo("sam@yourco.example")),
		"a cc the plan fixed too": edit(t, edit(t, edit(t, plan(inbox, token.NewScope("mail:send", []string{"send"}, false,
			map[string][]string{"to": {"sam@yourco.example"}, "cc": {"copy@elsewhere.example"}})), 5, withCc), 6, withCc), 7, withCc),
		"the same grant listed twice, once asking first": plan(token.NewScope("mail:inbox", []string{"read"}, true, nil), inbox,
			sendTo("sam@yourco.example")),
	} {
		for _, p := range replay(log).Problems {
			if p.Rule == audit.RuleGrant {
				t.Errorf("%s: %v", name, p)
			}
		}
	}
}

// What the log holds only by digest cannot be compared with what the plan
// fixed. The replay says so, and does not call it a broken rule.
func TestReplayCannotCheckALimitOnAHiddenValue(t *testing.T) {
	recs := healthy(t)
	limit := func(body string) *audit.Report {
		return replay(edit(t, recs, 1, func(e *journal.Entry) {
			e.Detail["scopes"] = []token.Scope{token.NewScope("mail:inbox", []string{"read"}, false, nil),
				token.NewScope("mail:send", []string{"send"}, false, map[string][]string{"body": {body}})}
		}))
	}
	grant := func(list []audit.Finding) (out []audit.Finding) {
		for _, f := range list {
			if f.Rule == audit.RuleGrant {
				out = append(out, f)
			}
		}
		return out
	}
	// The body that was sent is one the plan allows: recognized by its digest.
	if rep := limit("Tuesday works."); len(grant(rep.Problems)) != 0 || len(grant(rep.Warnings)) != 0 {
		t.Fatalf("problems %v, warnings %v", rep.Problems, rep.Warnings)
	}
	// Some other body: the log cannot tell, and says that.
	rep := limit("Something else.")
	if w := grant(rep.Warnings); len(grant(rep.Problems)) != 0 || len(w) != 1 || !strings.Contains(w[0].What, "could not be checked") {
		t.Fatalf("problems %v, warnings %v", rep.Problems, rep.Warnings)
	}
}

// One run that uses every way an action can be justified: a fixed recipient,
// a step that asks first, an attachment, a sub-agent's narrower grant, and
// the things a person and the system may do outside a task.
func TestReplayAcceptsEverythingAPlanCovers(t *testing.T) {
	ctx := context.Background()
	w := simoffice.New()
	w.AddMessage(simoffice.Message{ID: "msg_3", From: "lena@parkconsulting.example", Subject: "Time?", Body: "30 minutes?"})
	w.AddFile("/Notes/acme.md", "Acme renewal notes.")
	log := &journal.Memory{}
	b, err := broker.New(ctx, broker.Config{Log: log, Origin: "box.test/activity", Tools: w.Tools(),
		PersonActions: []broker.Direct{{Tool: "files", Verb: "write"}},
		SystemActions: []broker.Direct{{Tool: "mail", Verb: "flag"}}})
	if err != nil {
		t.Fatal(err)
	}
	ran := func(o broker.Outcome) {
		t.Helper()
		if !o.OK() {
			t.Fatalf("%s: %s", o.Status, o.Reason)
		}
	}
	ran(b.Act(ctx, "dana", "files", "write", map[string]any{"path": "/Notes/todo.md", "text": "Call Lena."}))
	ran(b.System(ctx, "mail", "flag", map[string]any{"id": "msg_3"}, "matched a pattern"))

	id, tok, err := b.StartTask(ctx, broker.Plan{Who: "dana", Request: "Send Lena the notes", Scopes: []token.Scope{
		token.NewScope("mail:inbox", []string{"read"}, false, nil),
		token.NewScope("files:/Notes", []string{"read"}, false, nil),
		token.NewScope("files:/Notes", []string{"write"}, true, nil),
		token.NewScope("mail:send", []string{"send"}, false, map[string][]string{"to": {"lena@parkconsulting.example"}}),
	}})
	if err != nil {
		t.Fatal(err)
	}
	ran(b.Call(ctx, tok, journal.Reader, "mail", "read", map[string]any{"id": "msg_3"}))
	asked := b.Call(ctx, tok, journal.Planner, "files", "write", map[string]any{"path": "/Notes/reply.md", "text": "Draft."})
	ran(b.Approve(ctx, asked.Approval, "dana"))
	asked = b.Call(ctx, tok, journal.Planner, "mail", "send", map[string]any{"to": "lena@parkconsulting.example",
		"subject": "Notes", "body": "Attached.", "attachments": []any{"/Notes/acme.md"}})
	ran(b.Approve(ctx, asked.Approval, "dana"))
	child, err := b.Delegate(ctx, tok, journal.Planner, []token.Scope{token.NewScope("files:/Notes/acme.md", []string{"read"}, false, nil)}, 0)
	if err != nil {
		t.Fatal(err)
	}
	ran(b.Call(ctx, child, journal.Reader, "files", "read", map[string]any{"path": "/Notes/acme.md"}))
	if _, err := b.EndTask(ctx, id, ""); err != nil {
		t.Fatal(err)
	}

	rep := replay(log.Records())
	if !rep.OK() || len(rep.Warnings) != 0 || rep.Sent != 1 || rep.Approvals != 2 {
		t.Fatalf("problems %v, warnings %v, %+v", rep.Problems, rep.Warnings, rep)
	}
	// The attachment is in the log as something the send also touched.
	found := false
	for _, e := range log.Entries() {
		found = found || (e.Decision == journal.Allowed && len(e.Also) == 1 && e.Also[0] == journal.Touch{Resource: "files:/Notes/acme.md", Verb: "read"})
	}
	if !found {
		t.Fatal("the attachment is not recorded as part of the send")
	}
}

func TestReplayCatchesAForgedReceipt(t *testing.T) {
	recs := healthy(t)
	var st receipt.Statement
	if err := json.Unmarshal(recs[10], &st); err != nil {
		t.Fatal(err)
	}
	forge := func(change func(*receipt.Statement)) [][]byte {
		s := st
		s.Approvals = slices.Clone(st.Approvals)
		change(&s)
		raw, _ := journal.Encode(s)
		out := slices.Clone(recs)
		out[10] = raw
		return out
	}
	wantProblem(t, replay(forge(func(s *receipt.Statement) { s.Approvals[0].By = "sam" })), audit.RuleReceipt)
	wantProblem(t, replay(forge(func(s *receipt.Statement) { s.Approvals = nil })), audit.RuleReceipt)
	wantProblem(t, replay(forge(func(s *receipt.Statement) { s.Approvals[0].Time = "2026-01-05T09:00:00.000000Z" })), audit.RuleReceipt)
	wantProblem(t, replay(forge(func(s *receipt.Statement) { s.Approvals[0].Action = "send mail:other" })), audit.RuleReceipt)
	wantProblem(t, replay(forge(func(s *receipt.Statement) { s.Who = "sam" })), audit.RuleReceipt)
	wantProblem(t, replay(forge(func(s *receipt.Statement) { s.Log = "another.test/activity" })), audit.RuleReceipt)
	wantProblem(t, replay(forge(func(s *receipt.Statement) { s.Task = "task_0000000000000000" })), audit.RuleReceipt)
	wantProblem(t, replay(slices.Concat(recs, recs[10:])), audit.RuleReceipt) // two receipts for one task
	wantProblem(t, replay(forge(func(s *receipt.Statement) { s.Time = "yesterday" })), audit.RuleFormat)
	wantProblem(t, replay(forge(func(s *receipt.Statement) { // correct as far as it goes, and it stops short
		var roll receipt.Roll
		for i := 1; i <= 8; i++ {
			roll.Add(uint64(i), journal.LeafHash(recs[i]))
		}
		s.Entries = roll.Entries()
	})), audit.RuleReceipt)
}

// Listing one approval twice must not make up for one that is left out.
func TestAReceiptCannotHideAnApproval(t *testing.T) {
	recs := healthy(t)
	var st receipt.Statement
	if err := json.Unmarshal(recs[10], &st); err != nil {
		t.Fatal(err)
	}
	// The same task, with its send approved and run a second time.
	again := slices.Concat(recs[:9], recs[5:9])
	for i, ref := range map[int]uint64{10: 9, 11: 10, 12: 11} {
		again = edit(t, again, i, func(e *journal.Entry) { e.Ref = &ref })
	}
	again = append(again, recs[9])
	var roll receipt.Roll
	for i, r := range again[1:] {
		roll.Add(uint64(i+1), journal.LeafHash(r))
	}
	st.Entries = roll.Entries()
	first := st.Approvals[0]
	second := first
	second.Entry = 10
	with := func(a ...receipt.Approval) [][]byte {
		s := st
		s.Approvals = a
		raw, err := journal.Encode(s)
		if err != nil {
			t.Fatal(err)
		}
		return append(slices.Clone(again), raw)
	}
	if rep := replay(with(first, second)); !rep.OK() {
		t.Fatalf("the honest receipt has problems: %v", rep.Problems)
	}
	wantProblem(t, replay(with(first)), audit.RuleReceipt)
	wantProblem(t, replay(with(first, first)), audit.RuleReceipt)
}

// A record has to read the same to everyone. Readers of JSON differ in what
// they do with a name that is there twice or spelled in another case, with
// bytes that are not text, and with what follows the value.
func TestARecordReadsTheSameToEveryone(t *testing.T) {
	recs := healthy(t)
	with := func(i int, old, new string) [][]byte {
		t.Helper()
		if !strings.Contains(string(recs[i]), old) {
			t.Fatalf("record %d has no %s", i, old)
		}
		out := slices.Clone(recs)
		out[i] = []byte(strings.Replace(string(recs[i]), old, new, 1))
		return out
	}
	for name, log := range map[string][][]byte{
		"a name that is there twice":          with(7, `{"type"`, `{"who":"sam","type"`),
		"a type that is there twice":          with(7, `{"type"`, `{"type":"something-else/v1","type"`),
		"a name twice inside the arguments":   with(7, `"args":{`, `"args":{"to":"lena@parkconsulting.example",`),
		"bytes that are not text":             with(7, `"who":"dana"`, "\"who\":\"dan\xff\""),
		"half a character":                    with(7, `"who":"dana"`, `"who":"\ud800"`),
		"a second value after the first":      with(7, `{"type"`, `{} {"type"`),
		"no object at all":                    with(7, string(recs[7]), `"nothing to see here"`),
		"null":                                with(7, string(recs[7]), `null`),
		"nested without end":                  with(7, string(recs[7]), strings.Repeat("[", 30000)+strings.Repeat("]", 30000)),
		"a time that is no time":              with(7, `"time":"`, `"time":"x`),
		"a time in another form":              with(7, `Z","decision"`, `+00:00","decision"`),
		"a field of the wrong kind":           with(7, `"ref":6`, `"ref":"6"`),
		"a reference that is no whole number": with(7, `"ref":6`, `"ref":6.0`),
	} {
		t.Run(name, func(t *testing.T) { wantProblem(t, replay(log), audit.RuleFormat) })
	}

	// A name in another case is another name. This record has no approval.
	wantProblem(t, replay(with(7, `"ref":6`, `"REF":6`)), audit.RuleApproval)
	// A field this version does not know changes nothing.
	log := with(8, `{"type"`, `{"who_else":["sam"],"type"`)
	for _, p := range replay(log).Problems {
		if p.Rule != audit.RuleReceipt { // the receipt commits to the record as it was
			t.Errorf("a field that is not known: %v", p)
		}
	}
}

func TestReplayWarnings(t *testing.T) {
	recs := healthy(t)
	has := func(rep *audit.Report, part string) bool {
		for _, w := range rep.Warnings {
			if strings.Contains(w.What, part) {
				return true
			}
		}
		return false
	}
	// An action cut off before its outcome was written.
	if rep := replay(recs[:3]); !rep.OK() || !has(rep, "no outcome is on record") {
		t.Fatalf("%+v", rep)
	}
	// A task that ended without a receipt.
	if rep := replay(recs[:10]); !rep.OK() || !has(rep, "has no receipt") {
		t.Fatalf("%+v", rep)
	}
	// A record type from a newer version.
	if rep := replay(append(slices.Clone(recs), []byte(`{"type":"future-thing/v9"}`))); !rep.OK() || rep.Other != 1 {
		t.Fatalf("%+v", rep)
	}
	// A clock that went backwards.
	back := edit(t, recs, 3, func(e *journal.Entry) { e.Time = "2001-01-01T00:00:00.000000Z" })
	if rep := replay(back); !has(rep, "earlier than the record before it") {
		t.Fatalf("%+v", rep)
	}
}

// restarted returns the records of a task that goes on after a restart:
//
//	0 started          4 started, picks the task up with record 3 waiting
//	1 plan_approved    5 approved (3)
//	2 needs_approval   6 allowed
//	3 needs_approval   7 executed
func restarted(t testing.TB) [][]byte {
	t.Helper()
	ctx := context.Background()
	w := simoffice.New()
	log := &journal.Memory{}
	st := &keeper{log: log}
	start := func() *broker.Broker {
		b, err := broker.New(ctx, broker.Config{Log: log, Origin: "box.test/activity", Tools: w.Tools(), State: st})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	b := start()
	_, tok, err := b.StartTask(ctx, broker.Plan{Who: "dana", Scopes: []token.Scope{token.NewScope("mail:send", []string{"send"}, false, nil)}})
	if err != nil {
		t.Fatal(err)
	}
	b.Call(ctx, tok, journal.Planner, "mail", "send", map[string]any{"to": "lee@yourco.example", "body": "Monday works."})
	p := b.Call(ctx, tok, journal.Planner, "mail", "send", map[string]any{"to": "sam@yourco.example", "body": "Tuesday works."})
	b = start()
	b.Approve(ctx, p.Approval, "dana")
	if recs := log.Records(); len(recs) != 8 {
		t.Fatalf("expected 8 records, got %d", len(recs))
	}
	return log.Records()
}

type keeper struct {
	log  *journal.Memory
	data []byte
}

func (k *keeper) Save(data []byte) error { k.data = data; return nil }
func (k *keeper) Load() ([]byte, error)  { return k.data, nil }
func (k *keeper) History(_ context.Context, from uint64, each func(uint64, []byte) error) error {
	for i, rec := range k.log.Records()[from:] {
		if err := each(from+uint64(i), rec); err != nil {
			return err
		}
	}
	return nil
}

// A list of tasks that cannot be read to its end picks up none of them.
func TestAHalfReadableRestart(t *testing.T) {
	recs := edit(t, restarted(t), 4, func(e *journal.Entry) {
		e.Detail["resumed"] = append(e.Detail["resumed"].([]any), "and one more")
	})
	rep := replay(recs)
	wantProblem(t, rep, audit.RuleFormat)
	wantProblem(t, rep, audit.RuleRestart)
	if rep.Resumed != 0 {
		t.Errorf("picked up %d tasks", rep.Resumed)
	}
}

func TestReplayOfARestart(t *testing.T) {
	recs := restarted(t)
	if rep := replay(recs); !rep.OK() || rep.Resumed != 1 || rep.Sent != 1 {
		t.Fatalf("%+v", rep)
	}
	var task string
	edit(t, recs, 1, func(e *journal.Entry) { task = e.Task })
	resumes := func(v any) func(*journal.Entry) {
		return func(e *journal.Entry) { e.Detail["resumed"] = v }
	}
	entry := func(i int, change func(*journal.Entry)) []byte { return edit(t, recs, i, change)[i] }

	for name, bad := range map[string]struct {
		recs [][]byte
		rule string
	}{
		"nothing was picked up": {edit(t, recs, 4, resumes(nil)), audit.RuleRestart},
		"another task was":      {edit(t, recs, 4, resumes([]any{map[string]any{"task": "task_other"}})), audit.RuleRestart},
		"the request was not": {edit(t, recs, 4, resumes([]any{map[string]any{"task": task, "waiting": []any{2}}})),
			audit.RuleRefs},
		"a request nobody made":  {edit(t, recs, 4, resumes([]any{map[string]any{"task": task, "waiting": []any{1, 2, 3}}})), audit.RuleRestart},
		"a list nobody can read": {edit(t, recs, 4, resumes("everything")), audit.RuleFormat},
		"it had ended": {slices.Insert(slices.Clone(recs), 4, entry(1, func(e *journal.Entry) { e.Decision = journal.AccessEnded })),
			audit.RuleRestart},
		"an earlier restart ended it": {slices.Insert(slices.Clone(recs), 4, recs[0]), audit.RuleRestart},
		"the grant had run out":       {edit(t, recs, 6, func(e *journal.Entry) { e.Time = "2199-01-01T00:00:00.000000Z" }), audit.RuleLifetime},
	} {
		t.Run(name, func(t *testing.T) { wantProblem(t, replay(bad.recs), bad.rule) })
	}
}
