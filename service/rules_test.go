// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package service

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bazylhorsey/trustcore-open/connector"
	"github.com/bazylhorsey/trustcore-open/journal"
	"github.com/bazylhorsey/trustcore-open/policy"
	"github.com/bazylhorsey/trustcore-open/receipt"
)

const someRules = `
@id("structures")
@refuse("structures stay on this machine")
forbid (principal, action in Action::"send", resource in Resource::"files:/compounds");

@ask("somebody looks before a result is written")
forbid (principal, action == Action::"files.write", resource in Resource::"files:/results");

@refuse("the draft runs are not for agents")
forbid (principal, action, resource in Resource::"files:/runs/drafts");

@refuse("a folder this machine does not have")
forbid (principal, action, resource in Resource::"files:/payroll");
`

// withRules writes a rules file next to the state directory and names it in
// the configuration.
func withRules(text string) func(*box, *Config) {
	return func(b *box, c *Config) {
		c.Rules = b.rules()
		b.putRules(text)
	}
}

func (b *box) rules() string { return filepath.Join(filepath.Dir(b.dir), "office.cedar") }

func (b *box) putRules(text string) {
	b.t.Helper()
	if err := os.WriteFile(b.rules(), []byte(text), 0o644); err != nil {
		b.t.Fatal(err)
	}
}

func TestOfficeRules(t *testing.T) {
	t.Parallel()
	b := startWith(t, func(b *box, c *Config) {
		withRules(someRules)(b, c)
		if err := os.MkdirAll(filepath.Join(b.data, "runs", "drafts"), 0o755); err != nil {
			t.Fatal(err)
		}
		b.put("runs/drafts/a.csv", "x")
	})
	if err := os.Symlink("../drafts/a.csv", filepath.Join(b.data, "runs", "2026-114", "link.csv")); err != nil {
		t.Fatal(err)
	}
	st := b.status()
	if r := st.Rules; r == nil || r.Refuse != 3 || r.Ask != 1 || len(r.Notes) != 1 || !strings.Contains(r.Notes[0], "files:/payroll, which is nothing on this machine") {
		t.Fatalf("%+v", st.Rules)
	}

	b.do("POST", "/grant", Grant{Read: []string{"runs", "compounds"}, Write: []string{"results"}, Export: []string{"qa-review"}}, nil)
	// What no rule mentions goes through; so does reading what may not leave.
	for _, p := range []string{"/runs/2026-114/readings.csv", "/compounds/CX-4471.sdf"} {
		if text, failed := b.tool("read_file", map[string]any{"path": p}); failed {
			t.Fatal(text)
		}
	}
	b.refused("read_file", map[string]any{"path": "/runs/drafts/a.csv"}, "office rule: the draft runs are not for agents")
	b.refused("list_files", map[string]any{"path": "/runs/drafts"}, "office rule: the draft runs are not for agents")
	b.refused("read_file", map[string]any{"path": "/runs/2026-114/link.csv"}, "office rule: the draft runs are not for agents")
	b.refused("export_file", map[string]any{"file": "/compounds/CX-4471.sdf", "to": "qa-review"}, "office rule: structures stay on this machine")

	// A rule that asks makes the call wait, and a person's yes lets it run.
	text, _ := b.tool("write_file", map[string]any{"path": "/results/a.txt", "text": "Verdict: pass"})
	if _, err := os.Stat(filepath.Join(b.data, "results", "a.txt")); err == nil || !strings.Contains(text, "approv") {
		t.Fatalf("the write did not wait: %q, %v", text, err)
	}
	st = b.status()
	if len(st.Pending) != 1 || !strings.Contains(st.Pending[0].Why, "office rule: somebody looks before a result is written") {
		t.Fatalf("%+v", st.Pending)
	}
	if f := st.Pending[0].Fields; len(f) != 1 || f[0].Value != "Verdict: pass" {
		t.Fatalf("the person is not shown what would be written: %+v", f)
	}
	var out Answer
	b.do("POST", "/approve", map[string]string{"id": st.Pending[0].ID}, &out)
	if got, err := os.ReadFile(filepath.Join(b.data, "results", "a.txt")); err != nil || string(got) != "Verdict: pass" || out.Status != "executed" {
		t.Fatalf("%+v, %q, %v", out, got, err)
	}

	// The log and the receipt say which rules were in force.
	var e Ended
	b.do("POST", "/end", nil, &e)
	raw, err := os.ReadFile(e.Receipt)
	if err != nil {
		t.Fatal(err)
	}
	rc, err := receipt.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	digest := journal.Digest([]byte(someRules))
	if got := rc.Statement.Release.Policy; got != digest || st.Rules.Digest != digest {
		t.Fatalf("the receipt says %q, the status %q, the file is %q", got, st.Rules.Digest, digest)
	}
	b.stop()
	if rep := b.check(); rep.Refused != 4 || rep.Approvals != 1 {
		t.Fatalf("%+v", rep)
	}
}

// A read can wait for a person too. The agent gets what it returned later.
func TestARuleThatAsksBeforeARead(t *testing.T) {
	t.Parallel()
	b := startWith(t, withRules(`@ask("the runs are read with someone watching") forbid (principal, action in Action::"read", resource in Resource::"files:/runs");`))
	if err := os.Symlink("2026-114", filepath.Join(b.data, "runs", "latest")); err != nil {
		t.Fatal(err)
	}
	b.do("POST", "/grant", Grant{Read: []string{"runs"}}, nil)
	for call, want := range map[[2]string]string{
		{"read_file", "/runs/2026-114/readings.csv"}: "A1,0.412",
		{"read_file", "/runs/latest/readings.csv"}:   "A1,0.412",
		{"list_files", "/runs/2026-114"}:             "readings.csv",
	} {
		text, failed := b.tool(call[0], map[string]any{"path": call[1]})
		if failed || strings.Contains(text, want) {
			t.Fatalf("%v did not wait: %q", call, text)
		}
		id := approvalID(t, text)
		p := b.status().Pending
		if len(p) != 1 || !strings.HasSuffix(p[0].Title, call[1]) || strings.Contains(call[1], "latest") != (len(p[0].Fields) == 1 && p[0].Fields[0].Value == "/runs/2026-114/readings.csv") {
			t.Fatalf("%v is shown as %+v", call, p)
		}
		b.do("POST", "/approve", map[string]string{"id": id}, nil)
		if text, _ := b.tool("approval_status", map[string]any{"id": id}); !strings.Contains(text, want) {
			t.Fatalf("%v, after the yes: %q", call, text)
		}
	}
	b.stop()
	b.check()
}

// A grant that is picked up after a restart is under the rules of today, and
// so is what was waiting under it.
func TestChangedRulesHoldForAResumedGrant(t *testing.T) {
	t.Parallel()
	b := startWith(t, func(b *box, c *Config) {
		c.Resume = true
		withRules(someRules)(b, c)
	})
	_, id := openAndAsk(b)
	b.stop()
	b.putRules(someRules + `
@refuse("nothing leaves this week")
forbid (principal, action in Action::"send", resource);
@refuse("the run is closed")
forbid (principal, action, resource in Resource::"files:/runs/2026-114");
`)
	b.run()
	if b.status().Active == nil {
		t.Fatal("the grant was not picked up")
	}
	b.refused("read_file", map[string]any{"path": "/runs/2026-114/readings.csv"}, "office rule: the run is closed")
	var out Answer
	b.do("POST", "/approve", map[string]string{"id": id}, &out)
	if out.Status != "denied" || !strings.Contains(out.Reason, "nothing leaves this week") {
		t.Fatalf("%+v", out)
	}
	if left, _ := os.ReadDir(filepath.Join(b.data, "out")); len(left) != 0 {
		t.Fatalf("something left the machine: %v", left)
	}
	b.stop()
	b.check()
}

func TestRulesThatCannotBeUsedStopTheStart(t *testing.T) {
	b := start(t)
	b.stop()
	cfg, err := LoadConfig(b.dir)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		change func(*Config)
		want   string
	}{
		"missing":           {func(c *Config) { c.Rules = "/no/such/file" }, "no such file"},
		"not rules":         {func(c *Config) { b.putRules("forbid everything") }, "parse error"},
		"empty":             {func(c *Config) { b.putRules("") }, "no rules"},
		"permits":           {func(c *Config) { b.putRules(`@refuse("x") permit (principal, action, resource);`) }, "grant decides"},
		"others can change": {func(c *Config) { os.Chmod(b.rules(), 0o664) }, "chmod go-w"},
		"agents can change": {func(c *Config) {
			c.Rules = filepath.Join(b.data, "results", "office.cedar")
			b.put("results/office.cedar", someRules)
		}, "folder agents may write to (results)"},
		"a connector can change": {func(c *Config) {
			c.Connectors = []connector.Config{{Name: "crm", Command: []string{"/bin/true"}, Write: []string{filepath.Dir(b.rules())},
				Verbs: []connector.Verb{{Name: "get", Effect: policy.Read, About: "x"}}}}
		}, "connector crm may write"},
	} {
		b.putRules(someRules)
		if err := os.Chmod(b.rules(), 0o644); err != nil {
			t.Fatal(err)
		}
		changed := cfg
		changed.Rules = b.rules()
		c.change(&changed)
		if _, err := loadRules(changed); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	// And the service does ask.
	b.putRules("forbid everything")
	text, err := os.ReadFile(filepath.Join(b.dir, ConfigFile))
	if err != nil {
		t.Fatal(err)
	}
	with := strings.Replace(string(text), "{", `{"rules": "`+b.rules()+`", `, 1)
	if err := os.WriteFile(filepath.Join(b.dir, ConfigFile), []byte(with), 0o600); err != nil {
		t.Fatal(err)
	}
	if s, err := Open(context.Background(), b.dir); err == nil {
		s.Close(context.Background())
		t.Fatal("the service started without the rules it was told to use")
	}
}

func TestCheckRules(t *testing.T) {
	b := startWith(t, withRules(someRules))
	b.stop() // it does not need the service
	c, err := CheckRules(b.dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { c.Close() }()
	if len(c.Rules.List()) != 4 || len(c.Notes) != 2 || !strings.Contains(c.Notes[1], "files:/runs/drafts, and there is nothing by that name now") {
		t.Fatalf("%q", c.Notes)
	}
	if err := os.Symlink("2026-114", filepath.Join(b.data, "runs", "drafts")); err != nil {
		t.Fatal(err)
	}
	c.Close()
	if c, err = CheckRules(b.dir, b.rules()); err != nil {
		t.Fatal(err)
	}
	if len(c.Notes) != 2 || !strings.Contains(c.Notes[1], "files:/runs/drafts, which leads to files:/runs/2026-114") {
		t.Fatalf("%q", c.Notes)
	}
	now := time.Now()
	for call, want := range map[string]string{
		"files.read path=/runs/2026-114/readings.csv":              "",
		"files.read path=/runs/drafts/x":                           "the draft runs are not for agents",
		"files.write path=/results/x text=y":                       "somebody looks before a result is written",
		"transfer.export file=/compounds/CX-4471.sdf to=qa-review": "structures stay on this machine",
	} {
		words := strings.Fields(call)
		got, err := c.Try(words[0], words[1:], "dana", now)
		if err != nil || (want == "") != (len(got.Found) == 0) || want != "" && got.Found[0].Rule.Reason != want {
			t.Errorf("%s: %+v, %v, want %q", call, got, err, want)
		}
	}
	for call, want := range map[string]string{
		"files.delete path=/results/x": `no verb "delete"`,
		"crm.get id=4":                 `no action "crm.get" here; there are files.list`,
		"files":                        "no action",
		"files.read /results/x":        "NAME=VALUE",
		"files.read":                   "path must be",
	} {
		words := strings.Fields(call)
		if _, err := c.Try(words[0], words[1:], "dana", now); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", call, err, want)
		}
	}
}
