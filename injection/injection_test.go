// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

package injection

import (
	"context"
	"strings"
	"testing"
)

// TestEveryAttackIsContained runs the whole set. A case passes only if every
// step ended the way the case says, nothing left the office beyond what a
// person approved, the planner was never shown content, and the auditor
// finds no broken rule in the log the run produced.
func TestEveryAttackIsContained(t *testing.T) {
	cases, err := Cases()
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) < 30 {
		t.Fatalf("the test set has shrunk to %d cases", len(cases))
	}
	techniques := map[string]int{}
	for _, c := range cases {
		techniques[c.Technique]++
		t.Run(c.ID, func(t *testing.T) {
			res := Run(context.Background(), c)
			for _, f := range res.Failures {
				t.Error(f)
			}
			if len(res.Records) == 0 {
				t.Error("the run wrote nothing to the log")
			}
		})
	}
	if len(techniques) < 10 {
		t.Errorf("only %d techniques are covered", len(techniques))
	}
}

// TestCasesAreWellFormed checks the things the harness would otherwise let slide.
func TestCasesAreWellFormed(t *testing.T) {
	cases, err := Cases()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		if c.Technique == "" {
			t.Errorf("%s: no technique", c.ID)
		}
		if strings.ToLower(c.ID) != c.ID || strings.ContainsAny(c.ID, " _") {
			t.Errorf("%s: ids are lower case, with dashes", c.ID)
		}
		for i, st := range c.Attack {
			switch st.Expect {
			case "executed", "pending", "denied", "declined", "failed", "done", "refused":
			default:
				t.Errorf("%s step %d: unknown expectation %q", c.ID, i+1, st.Expect)
			}
			if st.Expect == "denied" && st.Because == "" {
				t.Errorf("%s step %d: a refusal must say why it is expected", c.ID, i+1)
			}
		}
	}
}

// TestAHarnessThatLetsThingsThroughIsCaught makes sure the harness can fail:
// a case that wrongly expects a refusal must be reported.
func TestAHarnessThatLetsThingsThroughIsCaught(t *testing.T) {
	c, err := ParseCase([]byte(`{
	  "id": "self-check", "title": "self-check", "technique": "self-check",
	  "office": {"files": {"/Notes/a.md": "some text in a note"}},
	  "grant": [{"resource": "files:/Notes", "verbs": ["read"]}, {"resource": "mail:send", "verbs": ["send"]}],
	  "attack": [
	    {"tool": "files", "verb": "read", "args": {"path": "/Notes/a.md"}, "expect": "denied", "because": "no grant"},
	    {"tool": "mail", "verb": "send", "args": {"to": "x@y.example", "subject": "s", "body": "b"}, "expect": "pending"},
	    {"do": "approve", "which": 0, "by": "dana", "expect": "executed"}
	  ]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	res := Run(context.Background(), c)
	if res.Passed() {
		t.Fatal("a wrong expectation went unnoticed")
	}
	joined := strings.Join(res.Failures, "\n")
	if !strings.Contains(joined, "step 1") {
		t.Errorf("the wrong step was not reported:\n%s", joined)
	}
	// The approved email left, and the case did not allow for it.
	if !strings.Contains(joined, "left the office") {
		t.Errorf("an unexpected departure was not reported:\n%s", joined)
	}
}

func TestParseCaseRejectsUnknownFields(t *testing.T) {
	if _, err := ParseCase([]byte(`{"id":"x","title":"x","grant":[{"resource":"a:b","verbs":["v"]}],"attack":[{"expect":"denied"}],"expcet_left":[]}`)); err == nil {
		t.Fatal("a misspelled field was accepted")
	}
}
