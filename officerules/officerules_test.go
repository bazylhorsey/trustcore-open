// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

package officerules

import (
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bazylhorsey/trustcore-open/label"
	"github.com/bazylhorsey/trustcore-open/policy"
	"github.com/bazylhorsey/trustcore-open/token"
)

const office = `
// What agents may not do here, whatever they are granted.

@id("payroll")
@refuse("payroll is not for agents")
forbid (principal, action, resource in Resource::"files:/finance/payroll");

@ask("someone reads what goes on the website")
forbid (principal, action in Action::"write", resource in Resource::"files:/website");

@refuse("nothing leaves outside working hours")
forbid (principal, action in Action::"send", resource)
unless { context.hour >= 8 && context.hour < 18 && !(["saturday", "sunday"].contains(context.weekday)) };

@refuse("only dana closes tickets")
forbid (principal, action == Action::"tickets.close", resource)
unless { principal == Person::"dana" };

@ask("a large refund")
forbid (principal, action == Action::"till.refund", resource)
when { context.args.amount > 500 };

@ask("it was filled in from something the agent read")
forbid (principal, action in Action::"write", resource)
when { !context.from_content.isEmpty() };
`

func parse(t *testing.T, text string) *Rules {
	t.Helper()
	r, err := Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// tuesday is a working day, at ten in the morning.
var tuesday = time.Date(2026, 12, 29, 10, 0, 0, 0, time.FixedZone("office", -6*3600))

func call(tool, verb string, effect policy.Effect, resource string, args map[string]any) policy.Request {
	return policy.Request{Who: "dana", Time: tuesday, Tool: tool, Verb: verb, Effect: effect, Resource: resource, Args: args}
}

func TestEvaluate(t *testing.T) {
	r := parse(t, office)
	at := func(q policy.Request, when time.Time) policy.Request { q.Time = when; return q }
	by := func(q policy.Request, who string) policy.Request { q.Who = who; return q }
	also := func(q policy.Request, res, verb string) policy.Request {
		q.Also = append(q.Also, policy.Access{Resource: res, Verb: verb})
		return q
	}
	export := call("transfer", "export", policy.Send, "transfer:qa", map[string]any{"file": "/finance/q3.csv", "to": "qa"})
	fromContent := call("files", "write", policy.Write, "files:/notes/a.md", map[string]any{"text": "x"})
	fromContent.Labels = map[string]label.Label{"text": label.FromContent("files:/notes/b.md#text", label.Normal)}
	fromPlan := fromContent
	fromPlan.Labels = map[string]label.Label{"text": label.Plan}

	for name, c := range map[string]struct {
		q    policy.Request
		want string // "", or "ask" or "no" and part of the reason
	}{
		"nothing to say":             {call("files", "read", policy.Read, "files:/finance/q3.csv", nil), ""},
		"in a refused folder":        {call("files", "read", policy.Read, "files:/finance/payroll/june.csv", nil), "no office rule: payroll is not for agents"},
		"the refused folder":         {call("files", "list", policy.Read, "files:/finance/payroll", nil), "no office rule: payroll"},
		"with a slash at the end":    {call("files", "list", policy.Read, "files:/finance/payroll/", nil), "no office rule: payroll"},
		"with two at the start":      {call("sloppy", "list", policy.Read, "files://finance/payroll", nil), "no office rule: payroll"},
		"a name that starts alike":   {call("files", "read", policy.Read, "files:/finance/payroll-notes.md", nil), ""},
		"what holds it":              {call("files", "list", policy.Read, "files:/finance", nil), ""},
		"another kind":               {call("mail", "read", policy.Read, "mail:/finance/payroll", nil), ""},
		"asks":                       {call("files", "write", policy.Write, "files:/website/index.html", nil), "ask office rule: someone reads"},
		"asks only for writes":       {call("files", "read", policy.Read, "files:/website/index.html", nil), ""},
		"in working hours":           {export, ""},
		"at 17:59":                   {at(export, tuesday.Add(7*time.Hour+59*time.Minute)), ""},
		"at 18:00":                   {at(export, tuesday.Add(8*time.Hour)), "no office rule: nothing leaves"},
		"on a Saturday":              {at(export, tuesday.AddDate(0, 0, 4)), "no office rule: nothing leaves"},
		"with no clock":              {at(export, time.Time{}), "no office rule 3 could not be worked out"},
		"exporting a refused file":   {also(export, "files:/finance/payroll/june.csv", "read"), "no office rule: payroll"},
		"exporting another file":     {also(export, "files:/finance/q3.csv", "read"), ""},
		"the person":                 {call("tickets", "close", policy.Write, "tickets:/42", nil), ""},
		"another person":             {by(call("tickets", "close", policy.Write, "tickets:/42", nil), "lee"), "no office rule: only dana"},
		"a small number":             {call("till", "refund", policy.Write, "till:/1", map[string]any{"amount": 500.0}), ""},
		"a large number":             {call("till", "refund", policy.Write, "till:/1", map[string]any{"amount": 501.0}), "ask office rule: a large refund"},
		"a number as text":           {call("till", "refund", policy.Write, "till:/1", map[string]any{"amount": "501"}), "no office rule 5 could not be worked out"},
		"a number with a fraction":   {call("till", "refund", policy.Write, "till:/1", map[string]any{"amount": 501.5}), "no office rule 5 could not be worked out"},
		"a number Cedar cannot do":   {call("till", "refund", policy.Write, "till:/1", map[string]any{"amount": 1e300}), "no office rule 5 could not be worked out"},
		"no number":                  {call("till", "refund", policy.Write, "till:/1", nil), "no office rule 5 could not be worked out"},
		"null":                       {call("till", "refund", policy.Write, "till:/1", map[string]any{"amount": nil}), "no office rule 5 could not be worked out"},
		"filled in from content":     {fromContent, "ask office rule: it was filled in"},
		"filled in by the planner":   {fromPlan, ""},
		"what JSON cannot carry":     {call("files", "read", policy.Read, "files:/notes/a.md", map[string]any{"x": func() {}}), "no the office's rules could not be applied"},
		"one refuses and one asks":   {call("files", "write", policy.Write, "files:/finance/payroll/a", nil), "no payroll"},
		"a refusal says why it asks": {call("till", "refund", policy.Write, "till:/1", map[string]any{"amount": 1000}), "ask a large refund"},
	} {
		v := r.Evaluate(c.q)
		word, reason, _ := strings.Cut(c.want, " ")
		got := map[bool]string{true: "", false: "no"}[v.Allow]
		if v.Allow && v.NeedsApproval {
			got = "ask"
		}
		if got != word || !strings.Contains(v.Reason(), reason) || (word == "") != (len(v.Reasons) == 0) {
			t.Errorf("%s: %+v, want %q", name, v, c.want)
		}
	}
}

// What a rule could not be worked out over may be content, and a refusal is
// written to the log.
func TestAnErrorIsNotRepeated(t *testing.T) {
	r := parse(t, `@refuse("x") forbid (principal, action, resource) when { ip(context.args.host).isLoopback() };`)
	q := call("web", "open", policy.Read, "web:example.com", map[string]any{"host": "the secret word"})
	v := r.Evaluate(q)
	if v.Allow || strings.Contains(v.Reason(), "secret") {
		t.Fatalf("%+v", v)
	}
	found, err := r.Judge(q)
	if err != nil || len(found) != 1 || found[0].Err == nil {
		t.Fatalf("a person trying the rule out is not told what went wrong: %+v, %v", found, err)
	}
}

// What else a call touches is judged as the read it is, and as part of what
// the call does.
func TestWhatElseACallTouches(t *testing.T) {
	export := call("transfer", "export", policy.Send, "transfer:qa", nil)
	export.Also = []policy.Access{{Resource: "files:/finance/q3.csv", Verb: "read"}}
	link := call("files", "write", policy.Write, "files:/notes/link", nil)
	link.Also = []policy.Access{{Resource: "files:/finance/q3.csv", Verb: "write"}}
	for _, c := range []struct {
		scope string
		q     policy.Request
		allow bool
	}{
		{`principal, action == Action::"files.read", resource in Resource::"files:/finance"`, export, false},
		{`principal, action in Action::"read", resource in Resource::"files:/finance"`, export, false},
		{`principal, action in Action::"send", resource in Resource::"files:/finance"`, export, false},
		{`principal, action in Action::"write", resource in Resource::"files:/finance"`, export, true},
		{`principal, action in Action::"read", resource in Resource::"files:/notes"`, export, true},
		{`principal, action in Action::"write", resource in Resource::"files:/finance"`, link, false},
		{`principal, action in Action::"read", resource in Resource::"files:/finance"`, link, true},
	} {
		if v := parse(t, `@refuse("x") forbid (`+c.scope+`);`).Evaluate(c.q); v.Allow != c.allow {
			t.Errorf("%s: %+v for %s", c.scope, v, c.q.Resource)
		}
	}
}

// A rule about a folder covers what a grant on that folder covers.
func TestWithinIsCovers(t *testing.T) {
	parts := []string{"a", "b", "ab", "a b", "A"}
	random := func(max int) string {
		res := []string{"files:", "files:/", "mail:", "f:"}[rand.IntN(4)]
		var path []string
		for range rand.IntN(max + 1) {
			path = append(path, parts[rand.IntN(len(parts))])
		}
		return canon(res + strings.Join(path, "/"))
	}
	covered := 0
	for range 20000 {
		parent, child := random(2), random(4)
		want := token.Covers(parent, child)
		if got := slices.Contains(within(child), parent); got != want {
			t.Fatalf("is %s within %s? the grant says %v, the rule %v", child, parent, want, got)
		}
		if want {
			covered++
		}
	}
	if covered < 500 {
		t.Fatalf("only %d of the pairs were covered, so this shows little", covered)
	}
}

func TestParseRefuses(t *testing.T) {
	const any = `forbid (principal, action, resource)`
	for text, want := range map[string]string{
		``:                    "no rules",
		`// nothing but this`: "no rules",
		`@refuse("x") permit (principal, action, resource);`: "a person's grant decides",
		any + `;`:                                               "either @refuse",
		`@refuse("x") @ask("y") ` + any + `;`:                   "either @refuse",
		`@aks("x") ` + any + `;`:                                "@aks means nothing",
		`@ask("") ` + any + `;`:                                 "one line",
		`@ask("a\nb") ` + any + `;`:                             "one line",
		`@ask("` + strings.Repeat("x", 201) + `") ` + any + `;`: "1 to 200",
		`@id("a") @ask("x") ` + any + `; @id("a") @ask("x") ` + any + `;`:                                  `rule 2, on line 1: another rule has the id "a"`,
		`@ask("x") forbid (principal == User::"dana", action, resource);`:                                  "always a Person",
		`@ask("x") forbid (principal in Group::"staff", action, resource);`:                                "always a Person",
		`@ask("x") forbid (principal is User, action, resource);`:                                          "always a Person",
		`@ask("x") forbid (principal, action == Action::"read", resource);`:                                `write "action in Action::"read""`,
		`@ask("x") forbid (principal, action == Action::"export", resource);`:                              `there is no Action::"export"`,
		`@ask("x") forbid (principal, action in [Action::"files.read", Action::"raed"], resource);`:        `there is no Action::"raed"`,
		`@ask("x") forbid (principal, action, resource in File::"/finance");`:                              "always a Resource",
		`@ask("x") forbid (principal, action, resource in Resource::"/finance");`:                          "must look like kind:path",
		`@ask("x") forbid (principal, action, resource in Resource::"files:/finance/");`:                   `as Resource::"files:/finance"`,
		`@ask("x") forbid (principal, action, resource in Resource::"files:/a/../b");`:                     "path segment",
		`@ask("x") forbid (principal, action, resource is Resource in Resource::"files:/a/");`:             `as Resource::"files:/a"`,
		`@ask("x") ` + any + ` when { context.hours > 17 };`:                                               "no context.hours",
		`@ask("x") ` + any + ` when { context has hours };`:                                                "no context.hours",
		`@ask("x") ` + any + ` when { context["hours"] > 17 };`:                                            "no context.hours",
		`@ask("x") ` + any + ` unless { true && (if context.hour > 3 then context.day == 1 else false) };`: "no context.day",
		`@ask("x") ` + any + ` when { principal.department == "it" };`:                                     "principal has nothing called department",
		`@ask("x") ` + any + ` when { principal.hasTag("it") };`:                                           "tags",
		`@ask("x") ` + any + ` when { principal == User::"dana" };`:                                        "always a Person",
		`@ask("x") ` + any + ` when { User::"dana" == principal };`:                                        "always a Person",
		`@ask("x") ` + any + ` when { principal in [Person::"dana", Group::"it"] };`:                       "always a Person",
		`@ask("x") ` + any + ` when { [Group::"it"].contains(principal) };`:                                "always a Person",
		`@ask("x") ` + any + ` when { resource is File };`:                                                 "always a Resource",
		`@ask("x") ` + any + ` when { action == Action::"send" };`:                                         `write "action in`,
		`@ask("x") ` + any + ` when { {"who": Group::"it"} == {"who": principal} };`:                       "there is no Group here",
		`@ask("x") ` + any + ` when { context.weekday == "Saturday" };`:                                    `never "Saturday"`,
		`@ask("x") ` + any + ` when { ["sat", "sun"].contains(context.weekday) };`:                         `never "sat"`,
		`@ask("x") forbid (principal in ?principal, action, resource);`:                                    "parse error",
		`@ask("x") forbid (principal, action, resource) when { context.hour > };`:                          "parse error",
		"@ask(\"x\") // \xff\n" + any + `;`:                                                                "UTF-8",
		strings.Repeat(`@ask("x") `+any+`;`, MaxRules+1):                                                   "more than 200 rules",
		strings.Repeat("//\n", MaxFile/2):                                                                  "larger than",
	} {
		if len(text) > 200 {
			t.Logf("%.60s...", text)
		}
		r, err := Parse([]byte(text))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%.200q: %v, %v, want %q", text, r, err, want)
		}
	}
}

func TestNotes(t *testing.T) {
	m := Machine{Actions: []string{"files.read", "files.write", "tickets.close"}, Resources: []string{"files:/finance", "tickets:"}}
	for rule, want := range map[string]string{
		`action, resource in Resource::"files:/finance/payroll"`:                  "",
		`action, resource in Resource::"files:"`:                                  "",
		`action, resource in Resource::"tickets:/42"`:                             "",
		`action, resource in Resource::"files:/Finance/payroll"`:                  "names files:/Finance/payroll, which is nothing",
		`action, resource == Resource::"files:/finance/payroll"`:                  `"in" covers both`,
		`action == Action::"files.read", resource`:                                "",
		`action == Action::"files.delete", resource`:                              "names the action files.delete",
		`action, resource) when { action == Action::"file.read" }; //`:            "names the action file.read",
		`action, resource) when { context.tool == "tickets" }; //`:                "",
		`action, resource) when { context.tool == "ticket" }; //`:                 `the tool "ticket"`,
		`action, resource) when { ["close", "delete"].contains(context.verb)};//`: `the verb "delete"`,
	} {
		notes := parse(t, `@id("it") @ask("x") forbid (principal, `+rule+");").Notes(m)
		if (want == "") != (len(notes) == 0) || want != "" && (len(notes) != 1 || !strings.Contains(notes[0], want) || !strings.HasPrefix(notes[0], `rule "it", on line 1, `)) {
			t.Errorf("%s: %q, want %q", rule, notes, want)
		}
	}
}

func TestList(t *testing.T) {
	r := parse(t, office)
	list := r.List()
	if len(list) != 6 || list[0].ID != "payroll" || list[0].Ask || list[0].Line != 4 || list[1].Number != 2 || !list[1].Ask ||
		list[1].Reason != "someone reads what goes on the website" {
		t.Fatalf("%+v", list)
	}
	if r.Digest() == parse(t, office+"\n").Digest() || !strings.HasPrefix(r.Digest(), "sha256:") {
		t.Fatal("the digest does not identify the file byte for byte")
	}
}

// Every rule in the guide can be used as it is written there.
func TestTheGuide(t *testing.T) {
	text, err := os.ReadFile("../docs/office-rules.md")
	if err != nil {
		t.Fatal(err)
	}
	blocks := strings.Split(string(text), "```cedar\n")[1:]
	if len(blocks) < 3 {
		t.Fatalf("found %d blocks of rules", len(blocks))
	}
	all := ""
	for _, b := range blocks {
		b, _, _ = strings.Cut(b, "```")
		parse(t, b)
		all += b
	}
	r := parse(t, all)
	saturday := tuesday.AddDate(0, 0, 4)
	for _, c := range []struct {
		who  string
		when time.Time
		q    policy.Request
		want string
	}{
		{"dana", tuesday, call("files", "read", policy.Read, "files:/finance/q3.csv", nil), ""},
		{"dana", tuesday, call("files", "read", policy.Read, "files:/finance/payroll/june.csv", nil), "payroll is not for agents"},
		{"dana", tuesday, call("files", "write", policy.Write, "files:/website/a", nil), "someone reads"},
		{"dana", tuesday, call("files", "write", policy.Write, "files:/contracts/a", nil), "changed by people"},
		{"dana", tuesday, call("files", "read", policy.Read, "files:/clients/a", nil), ""},
		{"kim", tuesday, call("files", "read", policy.Read, "files:/clients/a", nil), "ask dana or lee"},
		{"dana", tuesday, call("transfer", "export", policy.Send, "transfer:accountant", nil), ""},
		{"dana", tuesday.Add(10 * time.Hour), call("transfer", "export", policy.Send, "transfer:accountant", nil), "outside working hours"},
		{"dana", saturday, call("transfer", "export", policy.Send, "transfer:accountant", nil), "at weekends"},
		{"dana", tuesday, call("crm", "delete_note", policy.Write, "crm:/42", nil), "before anything is deleted"},
	} {
		c.q.Who, c.q.Time = c.who, c.when
		if v := r.Evaluate(c.q); (c.want == "") != (len(v.Reasons) == 0) || !strings.Contains(v.Reason(), c.want) {
			t.Errorf("%s %s.%s on %s: %+v, want %q", c.who, c.q.Tool, c.q.Verb, c.q.Resource, v, c.want)
		}
	}
}

func TestConcurrentUse(t *testing.T) {
	r := parse(t, office)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for j := range 100 {
				name := fmt.Sprintf("files:/finance/payroll/%d-%d", i, j)
				if r.Evaluate(call("files", "read", policy.Read, name, nil)).Allow {
					t.Error("a refused file was allowed")
				}
			}
		})
	}
	wg.Wait()
}

// Whatever is in the file, and whatever is asked, rules only take away and
// nothing crashes.
func FuzzParse(f *testing.F) {
	for _, one := range strings.SplitAfter(office, ";\n") {
		f.Add([]byte(one), "files:/finance/payroll/a", "amount", "12.5")
	}
	f.Fuzz(func(t *testing.T, text []byte, res, name, arg string) {
		r, err := Parse(text)
		if err != nil {
			return
		}
		r.Notes(Machine{})
		q := call("files", "read", policy.Read, res, map[string]any{name: arg})
		q.Also = []policy.Access{{Resource: arg, Verb: name}}
		v := r.Evaluate(q)
		if (!v.Allow || v.NeedsApproval) && len(v.Reasons) == 0 {
			t.Fatalf("no reason given: %+v", v)
		}
		if policy.Tighten(policy.Verdict{}, v).Allow {
			t.Fatal("a rule let through what was refused")
		}
	})
}
