// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

package crosscheck_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/bazylhorsey/trustcore-open/audit"
	"github.com/bazylhorsey/trustcore-open/journal"
	"github.com/bazylhorsey/trustcore-open/label"
	"github.com/bazylhorsey/trustcore-open/policy"
	"github.com/bazylhorsey/trustcore-open/receipt"
)

type fields = map[string]any

// each changes every activity record and receipt that when holds for.
func each(recs [][]byte, when func(e fields) bool, do func(e fields)) {
	for i, r := range recs {
		if e, ok := decode(r).(fields); ok && when(e) {
			do(e)
			recs[i] = encode(e)
		}
	}
}

func is(name, value string) func(fields) bool {
	return func(e fields) bool { return e[name] == value }
}

func both(a, b func(fields) bool) func(fields) bool {
	return func(e fields) bool { return a(e) && b(e) }
}

func set(name string, value any) func(fields) {
	return func(e fields) { e[name] = plain(value) }
}

// within changes something inside a member that is an object, if it is one.
func within(member string, do func(fields)) func(fields) {
	return func(e fields) {
		if in, ok := e[member].(fields); ok {
			do(in)
		}
	}
}

// Which records of the day the changes below are aimed at.
var (
	plan        = is("decision", journal.PlanApproved)
	allowed     = is("decision", journal.Allowed)
	start       = is("decision", journal.Started)
	aReceipt    = is("type", receipt.StatementType)
	outsideTask = func(e fields) bool { return e["task"] == nil && e["type"] == journal.EntryType }
	aSend       = func(e fields) bool { return e["verb"] == "send" && e["task"] != nil && e["type"] == journal.EntryType }
	aRead       = func(e fields) bool { return e["verb"] == "read" && e["task"] != nil && e["type"] == journal.EntryType }
)

// scopes gives every plan of the day this grant.
func scopes(list ...fields) func([][]byte) {
	return func(recs [][]byte) { each(recs, plan, within("detail", set("scopes", list))) }
}

func grant(resource, verb string, constraints fields) fields {
	return fields{"resource": resource, "verbs": []string{verb}, "approval": false, "constraints": constraints}
}

// everythingElse is what the day needs besides sending.
var everythingElse = []fields{grant("files:", "read", nil), grant("files:", "write", nil), grant("mail:inbox", "read", nil)}

// limited gives every plan these limits on what it sends.
func limited(constraints fields) func([][]byte) {
	return scopes(append(slices.Clone(everythingElse), grant("mail:send", "send", constraints))...)
}

// sendsWith changes the arguments of everything that a task sends, in all of
// its records alike.
func sendsWith(do func(args fields)) func([][]byte) {
	return func(recs [][]byte) { each(recs, aSend, within("args", do)) }
}

func then(steps ...func([][]byte)) func([][]byte) {
	return func(recs [][]byte) {
		for _, step := range steps {
			step(recs)
		}
	}
}

func change(when func(fields) bool, do func(fields)) func([][]byte) {
	return func(recs [][]byte) { each(recs, when, do) }
}

const (
	problem = "problem"
	warning = "warning"
	fine    = "" // the change breaks no rule about the action
)

// aimed are changes that each go straight at one step of the procedure.
var aimed = []struct {
	what string
	do   func(recs [][]byte)
	kind string
	rule string
}{
	{"the system sends by itself", change(both(outsideTask, aVerb("send")), set("actor", "system")), problem, audit.RuleApproval},
	{"somebody without a name sends directly", change(both(outsideTask, aVerb("send")), set("who", "")), problem, audit.RulePerson},
	{"a planner outside any task", change(outsideTask, set("actor", "planner")), problem, audit.RuleGrant},
	{"nothing is allowed outside a task", change(start, within("detail", set("direct", nil))), problem, audit.RuleGrant},
	{"what is allowed outside a task has a member too many", change(start, within("detail", set("direct",
		fields{"person": []fields{{"tool": "files", "verb": "write", "when": "now"}}}))), problem, audit.RuleGrant},
	{"what is allowed outside a task for somebody else", then(limited(nil), change(start, within("detail", within("direct", set("planner", []fields{{"tool": "x", "verb": "y"}}))))), fine, audit.RuleGrant},

	{"every grant had run out", change(plan, within("detail", set("expires", "2027-01-15T08:00:00.000000Z"))), problem, audit.RuleLifetime},
	{"every grant had run out in the year 1", change(plan, within("detail", set("expires", "0001-01-01T00:00:00.000000Z"))), problem, audit.RuleLifetime},
	{"every action came a minute after its grant ran out", then(change(plan, within("detail", set("expires", "2027-01-15T09:59:00.999999Z"))),
		change(allowed, set("time", "2027-01-15T10:00:00.999999Z"))), fine, audit.RuleLifetime},
	{"every action came just over a minute after", then(change(plan, within("detail", set("expires", "2027-01-15T09:59:00.999999Z"))),
		change(allowed, set("time", "2027-01-15T10:00:01.000000Z"))), problem, audit.RuleLifetime},
	{"grants run out at the last moment there is", change(plan, within("detail", set("expires", "9999-12-31T23:59:59.999999Z"))), fine, audit.RuleLifetime},
	{"a grant that does not say when it runs out", change(plan, within("detail", set("expires", nil))), problem, audit.RuleGrant},
	{"a grant of nothing", change(plan, within("detail", set("scopes", []any{}))), problem, audit.RuleGrant},
	{"a grant with a member too many", scopes(fields{"resource": "files:", "verbs": []string{"read"}, "until": "noon"}), problem, audit.RuleGrant},
	{"a grant with a member in capitals", scopes(fields{"Resource": "files:", "verbs": []string{"read"}}), problem, audit.RuleGrant},
	{"a grant that asks first about everything", scopes(fields{"resource": "files:", "verbs": []string{"read", "write"}, "approval": true},
		fields{"resource": "mail:", "verbs": []string{"read", "send"}, "approval": true}), problem, audit.RuleGrant},
	{"two grants, one of which asks first", scopes(slices.Concat(everythingElse, []fields{{"resource": "files:", "verbs": []string{"read"}, "approval": true},
		grant("mail:send", "send", nil)})...), fine, audit.RuleGrant},

	{"any recipient", limited(nil), fine, audit.RuleGrant},
	{"no recipient at all", limited(fields{"to": nil}), problem, audit.RuleGrant},
	{"another recipient", limited(fields{"to": []string{"kim@elsewhere.example"}}), problem, audit.RuleGrant},
	{"the same recipient", then(limited(fields{"to": []string{"kim@elsewhere.example"}}), sendsWith(only("to", "kim@elsewhere.example"))), fine, audit.RuleGrant},
	{"a recipient the log holds by digest", then(limited(fields{"to": []string{"lee@yourco.example", "kim@elsewhere.example"}}),
		sendsWith(only("to", journal.Commitment("kim@elsewhere.example")))), fine, audit.RuleGrant},
	{"another recipient by digest", then(limited(fields{"to": []string{"lee@yourco.example"}}),
		sendsWith(only("to", journal.Commitment("kim@elsewhere.example")))), warning, audit.RuleGrant},
	{"a recipient who is the digest of nothing", then(limited(fields{"to": []string{""}}), sendsWith(only("to", journal.Commitment("")))), problem, audit.RuleGrant},
	{"the empty text as the recipient", then(limited(fields{"to": []string{""}}), sendsWith(only("to", ""))), fine, audit.RuleGrant},
	{"an empty list of recipients", then(limited(fields{"to": []string{"", "[]"}}), sendsWith(only("to", []any{}))), problem, audit.RuleGrant},
	{"null as a recipient", then(limited(fields{"to": []string{"", "null"}}), sendsWith(only("to", nil))), problem, audit.RuleGrant},
	{"null among the recipients", then(limited(fields{"to": []string{"", "null", "a"}}), sendsWith(only("to", []any{"a", nil}))), problem, audit.RuleGrant},
	{"a list in the list of recipients", then(limited(fields{"to": []string{"a", `["a"]`}}), sendsWith(only("to", []any{"a", []any{"a"}}))), problem, audit.RuleGrant},
	{"an object as a recipient", then(limited(fields{"to": []string{`{"a":1}`}}), sendsWith(only("to", fields{"a": 1}))), problem, audit.RuleGrant},
	{"numbers and such as recipients", then(limited(fields{"to": []string{"1.50", "true", "false", "a"}}),
		sendsWith(func(args fields) {
			only("to", nil)(args)
			args["to"] = decode([]byte(`["a",1.50,true,false,"true","1.50"]`))
		})), fine, audit.RuleGrant},
	{"a number written another way", then(limited(fields{"to": []string{"1.5"}}),
		sendsWith(func(args fields) { only("to", nil)(args); args["to"] = decode([]byte(`1.50`)) })), problem, audit.RuleGrant},
	{"a limit on something that is not there", then(limited(fields{"subject": []string{"Hello"}}), sendsWith(only("to", "a"))), problem, audit.RuleGrant},

	{"a copy next to a fixed recipient", then(limited(fields{"to": []string{"a"}}), sendsWith(only("to", "a", "cc", "b"))), problem, audit.RuleGrant},
	{"a copy by digest next to a fixed recipient", then(limited(fields{"to": []string{"a"}}), sendsWith(only("to", "a", "cc", journal.Commitment("b")))), problem, audit.RuleGrant},
	{"a copy that is an object with nothing in it", then(limited(fields{"to": []string{"a"}}), sendsWith(only("to", "a", "cc", fields{}))), problem, audit.RuleGrant},
	{"a copy to nobody", then(limited(fields{"to": []string{"a"}}), sendsWith(only("to", "a", "cc", "", "bcc", []any{}, "url", nil, "host", journal.Commitment(fields{})))), fine, audit.RuleGrant},
	{"a copy to a fixed address", then(limited(fields{"to": []string{"a"}, "cc": []string{"b"}}), sendsWith(only("to", "a", "cc", "b"))), fine, audit.RuleGrant},
	{"a copy next to a fixed subject", then(limited(fields{"subject": []string{"s"}}), sendsWith(only("to", "a", "cc", "b", "subject", "s"))), fine, audit.RuleGrant},
	{"all arguments by one digest", then(limited(nil), wholeArgs), fine, audit.RuleGrant},
	{"all arguments by one digest, and a limit", then(limited(fields{"to": []string{"a"}}), wholeArgs), warning, audit.RuleGrant},
	{"one sure grant and one that is not", then(scopes(append(slices.Clone(everythingElse), grant("mail:send", "send", fields{"to": []string{"a"}}),
		grant("mail:", "send", nil))...), wholeArgs), fine, audit.RuleGrant},

	{"it also touches what the plan covers", then(limited(nil), change(aSend, set("also", []journal.Touch{{Resource: "files:/x", Verb: "read"}}))), fine, audit.RuleGrant},
	{"it also touches what the plan does not", then(limited(nil), change(aSend, set("also", []journal.Touch{{Resource: "web:x", Verb: "read"}, {Resource: "files:/x", Verb: "erase"}}))), problem, audit.RuleGrant},
	{"it also touches what the plan limits", then(limited(fields{"n": []string{"a"}}), sendsWith(set("n", "a")),
		change(aSend, set("also", []journal.Touch{{Resource: "mail:send", Verb: "send"}}))), problem, audit.RuleGrant},

	{"a folder with a name that begins the same", then(limited(nil), change(aRead, set("resource", "files:/Notes2/x")), scopes(grant("files:/Notes", "read", nil))), problem, audit.RuleGrant},
	{"a folder with a slash at its end", then(change(aRead, set("resource", "files:/Notes/x")), scopes(append(slices.Clone(everythingElse[1:]), grant("files:/Notes//", "read", nil), grant("mail:", "send", nil))...)), fine, audit.RuleGrant},
	{"a resource without a kind", then(change(aRead, set("resource", "files")), scopes(append(slices.Clone(everythingElse[1:]), grant("files", "read", nil), grant("mail:", "send", nil))...)), fine, audit.RuleGrant},

	{"a read that names where to", change(allowed, set("labels", fields{"url": label.FromContent("x", "normal")})), problem, audit.RuleRouting},
	{"a read that names nothing of the kind", change(both(allowed, aRead), set("labels", fields{"path": label.FromContent("x", "normal")})), fine, audit.RuleRouting},
	{"a label of nothing", change(allowed, set("labels", fields{"to": nil})), problem, audit.RuleRouting},
	{"a trust that nobody knows", change(allowed, set("labels", fields{"to": fields{"trust": "Trusted"}})), problem, audit.RuleRouting},
	{"a sender nobody approved", change(both(allowed, aRead), set("labels", fields{"to": label.Label{Trust: "untrusted", Kind: "sender"}})), problem, audit.RuleRouting},
	{"content sent as content", change(aSend, set("labels", fields{"body": label.FromContent("x", "normal")})), fine, audit.RuleRouting},
	{"content sent as something else", change(both(aSend, allowed), func(e fields) {
		e["labels"], e["payload"] = plain(fields{"body": label.FromContent("x", "normal")}), nil
	}), problem, audit.RuleRouting},

	{"a private text in the log", change(aSend, func(e fields) {
		e["args"], e["labels"] = plain(fields{"to": "a"}), plain(fields{"to": label.Label{Trust: "trusted", Sensitivity: "private"}})
	}), problem, audit.RuleContent},
	{"a digest that is not one", change(aSend, within("args", set("body", fields{"$digest": "sha256:" + strings.Repeat("g", 64), "$bytes": 1}))), problem, audit.RuleContent},
	{"a digest without its size", change(aSend, within("args", set("body", fields{"$digest": journal.Digest(nil)}))), problem, audit.RuleContent},

	{"what is empty, left out", change(both(allowed, aSend), func(e fields) {
		for _, name := range []string{"also", "labels", "payload"} {
			switch v := e[name].(type) {
			case nil:
				e[name] = []any{}
				if name == "labels" {
					e[name] = fields{}
				}
			case []any:
				if len(v) == 0 {
					delete(e, name)
				}
			}
		}
	}), fine, audit.RuleShown},
	{"a label with more on it", change(both(allowed, aSend), within("labels", within("to", set("note", "x")))), fine, audit.RuleShown},
	{"another source on a label", change(both(allowed, aSend), within("labels", within("to", set("source", "x")))), problem, audit.RuleShown},
	{"one more argument that is null", change(both(allowed, aSend), within("args", set("x", nil))), problem, audit.RuleShown},
	{"a number for a text", then(sendsWith(set("n", "1")), change(both(allowed, aSend), within("args", set("n", 1)))), problem, audit.RuleShown},
	{"a number written another way is another", then(sendsWith(func(a fields) { a["n"] = decode([]byte("1.0")) }),
		change(both(allowed, aSend), within("args", set("n", 1)))), problem, audit.RuleShown},
	{"another order in the payload", then(change(aSend, set("payload", []string{"body", "subject"})), change(both(allowed, aSend), set("payload", []string{"subject", "body"}))), problem, audit.RuleShown},

	{"nobody picked up", change(start, within("detail", set("resumed", nil))), problem, audit.RuleRestart},
	{"nobody waiting", change(start, within("detail", func(d fields) {
		if list, ok := d["resumed"].([]any); ok {
			for _, r := range list {
				r.(fields)["waiting"] = nil
			}
		}
	})), problem, audit.RuleRefs},
	{"somebody waiting who is not", change(start, within("detail", func(d fields) {
		if list, ok := d["resumed"].([]any); ok {
			for _, r := range list {
				r.(fields)["waiting"] = plain([]int{-1, 0, 7, 1000})
			}
		}
	})), problem, audit.RuleRestart},
	{"picked up twice", change(start, within("detail", func(d fields) {
		if list, ok := d["resumed"].([]any); ok && len(list) > 0 {
			d["resumed"] = append(slices.Clone(list), list[0])
		}
	})), problem, audit.RuleRestart},

	{"nested as deep as may be", change(start, nested(999)), fine, audit.RuleFormat},
	{"nested deeper than that", change(start, nested(1000)), problem, audit.RuleFormat},
	{"nested deeper in a type nobody knows", change(start, and(nested(1000), set("type", "x"))), problem, audit.RuleFormat},
	{"no object", func(recs [][]byte) { recs[0] = []byte("null") }, problem, audit.RuleFormat},
	{"nothing", func(recs [][]byte) { recs[0] = []byte{} }, problem, audit.RuleFormat},
	{"a type that is a number", change(start, set("type", 1)), fine, audit.RuleFormat},

	{"a receipt with an approval twice", change(aReceipt, func(e fields) {
		if list, ok := e["approvals"].([]any); ok && len(list) > 0 {
			e["approvals"] = append(slices.Clone(list[:len(list)-1]), list[0], list[0])
		}
	}), problem, audit.RuleReceipt},
	{"a receipt without approvals", change(aReceipt, set("approvals", nil)), problem, audit.RuleReceipt},
	{"a receipt that covers nothing", change(aReceipt, set("entries", fields{"digest": journal.Digest(nil)})), problem, audit.RuleReceipt},
	{"a receipt with a time that is none", change(aReceipt, set("time", "soon")), problem, audit.RuleFormat},
	{"a receipt with a release that is none", change(aReceipt, set("release", "0.1.0")), problem, audit.RuleFormat},
}

// nested adds a member that is an array in an array, and so on.
func nested(deep int) func(fields) {
	return func(e fields) {
		var v any = "x"
		for range deep {
			v = []any{v}
		}
		e["deep"] = v
	}
}

func and(a, b func(fields)) func(fields) { return func(e fields) { a(e); b(e) } }

func aVerb(verb string) func(fields) bool { return is("verb", verb) }

// only replaces all arguments with these.
func only(pairs ...any) func(fields) {
	return func(args fields) {
		clear(args)
		for i := 0; i < len(pairs); i += 2 {
			args[pairs[i].(string)] = plain(pairs[i+1])
		}
	}
}

func wholeArgs(recs [][]byte) {
	each(recs, aSend, func(e fields) {
		if e["args"] != nil {
			e["args"] = plain(journal.Commitment(e["args"]))
		}
	})
}

func TestBothAgreeAboutAimedChanges(t *testing.T) {
	t.Parallel()
	s, base := startSecond(t), day(t)
	for _, c := range aimed {
		t.Run(c.what, func(t *testing.T) {
			recs := slices.Clone(base)
			c.do(recs)
			if c.rule != audit.RuleReceipt {
				refit(recs)
			}
			rep, err := s.compare(t, recs)
			if err != nil {
				t.Error(err)
			}
			got := fine
			if slices.ContainsFunc(rep.Warnings, func(f audit.Finding) bool { return f.Rule == c.rule }) {
				got = warning
			}
			if slices.ContainsFunc(rep.Problems, func(f audit.Finding) bool { return f.Rule == c.rule }) {
				got = problem
			}
			if got != c.kind {
				t.Errorf("%q: got %q, want %q\nproblems: %v\nwarnings: %v", c.rule, got, c.kind, rep.Problems, rep.Warnings)
			}
		})
	}
}

// Which names decide where something goes is a list, and the two have to have
// the same one.
func TestBothAgreeAboutDestinations(t *testing.T) {
	t.Parallel()
	s, base := startSecond(t), day(t)
	for _, name := range []string{"to", "cc", "bcc", "recipient", "recipients", "attendees", "share_with", "url", "host", "endpoint", "webhook",
		"destination", "To", "path", "address", "link", "uri", "email", ""} {
		recs := slices.Clone(base)
		each(recs, both(allowed, aRead), set("labels", fields{name: label.FromContent("x", "normal")}))
		rep, err := s.compare(t, recs)
		if err != nil {
			t.Error(err)
		}
		broken := slices.ContainsFunc(rep.Problems, func(f audit.Finding) bool { return f.Rule == audit.RuleRouting })
		if broken != slices.Contains(policy.Default().RoutingArgs, name) {
			t.Errorf("%q: %v", name, broken)
		}
	}
}

// A receipt lists at most 300 approvals. Only a task with more may leave
// some out.
func TestBothAgreeAboutManyApprovals(t *testing.T) {
	t.Parallel()
	s := startSecond(t)
	log := func(approvals, listed int) [][]byte {
		var recs [][]byte
		add := func(e journal.Entry) {
			e.Type, e.Time, e.Who = journal.EntryType, "2027-01-15T08:00:00.000000Z", "dana"
			raw, err := journal.Encode(e)
			if err != nil {
				t.Fatal(err)
			}
			recs = append(recs, raw)
		}
		add(journal.Entry{Decision: journal.Started, Actor: journal.System})
		add(journal.Entry{Decision: journal.PlanApproved, Actor: journal.Person, Task: "t", Detail: map[string]any{
			"expires": "2027-01-15T09:00:00.000000Z", "scopes": []fields{grant("mail:", "send", nil)}}})
		st := receipt.Statement{Type: receipt.StatementType, Time: "2027-01-15T08:00:00.000000Z", Log: origin, Who: "dana", Task: "t"}
		for range approvals {
			ask := uint64(len(recs))
			e := journal.Entry{Actor: journal.Planner, Task: "t", Tool: "mail", Verb: "send", Resource: "mail:send", Effect: "send"}
			for i, d := range []string{journal.NeedsApproval, journal.Approved, journal.Allowed, journal.Executed} {
				e.Decision, e.Actor, e.Ref = d, journal.Planner, nil
				if d == journal.Approved {
					e.Actor = journal.Person
				}
				if ref := ask + uint64(i) - 1; i > 0 {
					e.Ref = &ref
				}
				add(e)
			}
			if len(st.Approvals) < listed {
				st.Approvals = append(st.Approvals, receipt.Approval{By: "dana", Time: st.Time, Entry: ask + 1, Action: "send mail:send"})
			}
		}
		add(journal.Entry{Decision: journal.AccessEnded, Actor: journal.System, Task: "t"})
		raw, err := journal.Encode(st)
		if err != nil {
			t.Fatal(err)
		}
		recs = append(recs, raw)
		refit(recs)
		return recs
	}
	for _, c := range []struct {
		approvals, listed int
		ok                bool
	}{{299, 299, true}, {299, 298, false}, {300, 299, false}, {301, 300, true}, {301, 299, false}} {
		rep, err := s.compare(t, log(c.approvals, c.listed))
		if err != nil {
			t.Error(err)
		}
		if rep.OK() != c.ok {
			t.Errorf("%d approvals, %d listed: %v", c.approvals, c.listed, rep.Problems)
		}
	}
}
