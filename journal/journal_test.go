// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

package journal

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bazylhorsey/trustcore-open/label"
)

func TestEncodeDecodeRoundTrip(t *testing.T) {
	ref := uint64(7)
	e := Entry{Type: EntryType, Time: Stamp(time.Unix(1_800_000_000, 123456000)), Decision: Executed, Actor: Planner,
		Who: "dana", Task: "task_1", Tool: "mail", Verb: "archive", Resource: "mail:inbox/msg_1", Effect: "write",
		Args: map[string]any{"id": "msg_1", "note": "<b>&"}, Reason: "Archived", Ref: &ref}
	raw, err := Encode(e)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "\n") || strings.Contains(string(raw), "\\"+"u003c") {
		t.Fatalf("record is not one plain line: %s", raw)
	}
	if !strings.Contains(string(raw), `"time":"2027-01-15T08:00:00.123456Z"`) {
		t.Fatalf("time format: %s", raw)
	}
	got, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.Decision != Executed || *got.Ref != 7 || got.Args["note"] != "<b>&" {
		t.Fatalf("%+v", got)
	}
	if TypeOf(raw) != EntryType || TypeOf([]byte("not json")) != "" {
		t.Fatal("TypeOf")
	}
	if _, err := Decode([]byte(`{"type":"something-else/v1"}`)); err == nil {
		t.Fatal("decoded a record of another type")
	}
}

func TestLoggableKeepsContentOutOfTheLog(t *testing.T) {
	content := label.FromContent("mail:inbox/m1#body", label.Normal)
	private := label.Label{Trust: label.Trusted, Source: "plan", Sensitivity: label.Private}
	sender := label.Label{Trust: label.Untrusted, Source: "mail:inbox/m1#from", Kind: label.Sender, Sensitivity: label.Normal}
	long := strings.Repeat("a long list of addresses ", 100)
	args := map[string]any{
		"to":      "dana@yourco.example", // typed in the plan: readable
		"cc":      "vendor@else.example", // the sender of a message: readable
		"subject": "short subject",       // payload: hidden however short
		"body":    "short body",          // payload
		"note":    "short content",       // came from content
		"salary":  "91000",               // private
		"list":    long,                  // too large
		"flag":    true,
	}
	labels := map[string]label.Label{"to": label.Plan, "cc": sender, "subject": label.Plan, "body": label.Plan,
		"note": content, "salary": private, "list": label.Plan, "flag": label.Plan}
	out := Loggable(args, labels, []string{"subject", "body"})

	for _, k := range []string{"to", "cc", "flag"} {
		if out[k] != args[k] {
			t.Errorf("%s should be readable in the log, got %v", k, out[k])
		}
	}
	for _, k := range []string{"subject", "body", "note", "salary", "list"} {
		d, ok := out[k].(map[string]any)
		if !ok || d["$digest"] != Digest([]byte(args[k].(string))) || d["$bytes"] != len(args[k].(string)) {
			t.Errorf("%s should be a commitment, got %v", k, out[k])
		}
	}
	raw, err := Encode(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"short subject", "short body", "short content", "91000", "a long list"} {
		if strings.Contains(string(raw), text) {
			t.Errorf("%q was copied into the log form", text)
		}
	}
	if Loggable(nil, nil, nil) != nil {
		t.Fatal("nil args")
	}
}

func TestLoggableCapsTheWholeSet(t *testing.T) {
	args := map[string]any{}
	for i := 0; i < 40; i++ {
		args["arg"+strings.Repeat("x", i)] = strings.Repeat("y", 900) // each small enough to stay readable
	}
	out := Loggable(args, nil, nil)
	if !IsCommitment(any(out)) {
		t.Fatalf("a %d-argument call was written out in full", len(args))
	}
	again := Loggable(args, nil, nil)
	if out["$digest"] != again["$digest"] {
		t.Fatal("the same call was logged two different ways")
	}
}

func TestCommitment(t *testing.T) {
	if !IsCommitment(Commitment("abc")) || IsCommitment("abc") || IsCommitment(map[string]any{"$digest": "x", "$bytes": 1}) {
		t.Fatal("IsCommitment")
	}
	if c := Commitment("abc"); c["$digest"] != Digest([]byte("abc")) || c["$bytes"] != 3 {
		t.Fatalf("string: %v", c)
	}
	// Anything else is committed to by its JSON form, without HTML escaping.
	if c := Commitment([]any{"a<b", 1}); c["$digest"] != Digest([]byte(`["a<b",1]`)) {
		t.Fatalf("list: %v", c)
	}
	if !Hidden(label.FromContent("x", label.Normal)) || Hidden(label.Plan) {
		t.Fatal("Hidden")
	}
}

func TestEncodeRejectsOversizedRecords(t *testing.T) {
	e := Entry{Type: EntryType, Reason: strings.Repeat("x", MaxRecord)}
	if _, err := Encode(e); err == nil {
		t.Fatal("oversized record encoded")
	}
}

func TestMemory(t *testing.T) {
	m := &Memory{}
	raw, _ := Encode(Entry{Type: EntryType, Decision: Note, Actor: System})
	for i := uint64(0); i < 3; i++ {
		idx, err := m.Append(context.Background(), raw)
		if err != nil || idx != i {
			t.Fatalf("append %d: %d %v", i, idx, err)
		}
	}
	if len(m.Entries()) != 3 {
		t.Fatal("entries")
	}
	m.Fail = errors.New("disk full")
	if _, err := m.Append(context.Background(), raw); err == nil {
		t.Fatal("append succeeded while failing")
	}
}

// Whatever looks like a commitment in the log is one. A caller cannot pass a
// value shaped like a commitment and have it logged as if the log had hidden
// something else.
func TestACallerCannotFakeACommitment(t *testing.T) {
	fake := map[string]any{"$digest": "sha256:" + strings.Repeat("0", 64), "$bytes": 5}
	if !IsCommitment(fake) {
		t.Fatal("the fake is not shaped like a commitment")
	}
	out := Loggable(map[string]any{"to": fake}, nil, nil)
	if !IsCommitment(out["to"]) || out["to"].(map[string]any)["$digest"] == fake["$digest"] {
		t.Fatalf("a look-alike was logged as given: %v", out["to"])
	}
	// Whatever Go type the caller used to build it.
	typed := Loggable(map[string]any{"to": map[string]int{"$bytes": 5}, "cc": map[string]any{"$digest": fake["$digest"], "$bytes": int64(5)}}, nil, nil)
	if IsCommitment(typed["to"]) || !IsCommitment(typed["cc"]) || typed["cc"].(map[string]any)["$digest"] == fake["$digest"] {
		t.Fatalf("%v", typed)
	}
	// A value with a "$bytes" that is not a number is not a commitment, to a writer or a reader.
	if IsCommitment(map[string]any{"$digest": fake["$digest"], "$bytes": "5"}) {
		t.Fatal("a string size was accepted")
	}
	// The same for a whole set of arguments shaped like one.
	whole := Loggable(map[string]any{"$digest": fake["$digest"], "$bytes": 5}, nil, nil)
	if !IsCommitment(whole) || whole["$digest"] == fake["$digest"] {
		t.Fatalf("a look-alike set was logged as given: %v", whole)
	}
}
