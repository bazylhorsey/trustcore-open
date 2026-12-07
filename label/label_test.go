// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

package label

import (
	"reflect"
	"testing"
)

func TestResolveCarriesLabels(t *testing.T) {
	s := NewStore()
	r := s.Put("task_1", "attacker@example.net", FromContent("mail:inbox/msg_7#body", Normal))
	vals, labels, err := Resolve(map[string]any{
		"to":      map[string]any{"handle": r.Handle},
		"subject": "Hello",
	}, s, "task_1")
	if err != nil {
		t.Fatal(err)
	}
	if vals["to"] != "attacker@example.net" || !labels["to"].IsUntrusted() || labels["to"].Kind != Content {
		t.Fatalf("to: %v %+v", vals["to"], labels["to"])
	}
	if labels["subject"] != Plan {
		t.Fatalf("subject label %+v", labels["subject"])
	}
	if _, _, err := Resolve(map[string]any{"x": Ref{Handle: "h999"}}, s, "task_1"); err == nil {
		t.Fatal("unknown handle resolved")
	}
}

func TestNestedHandleTaintsTheWholeArgument(t *testing.T) {
	s := NewStore()
	bad := s.Put("task_1", "attacker@example.net", FromContent("mail:inbox/msg_7#body", Private))
	vals, labels, err := Resolve(map[string]any{
		"to": []any{"dana@yourco.example", bad},
	}, s, "task_1")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(vals["to"], []any{"dana@yourco.example", "attacker@example.net"}) {
		t.Fatalf("to = %v", vals["to"])
	}
	l := labels["to"]
	if !l.IsUntrusted() || l.Sensitivity != Private || l.Source != "mail:inbox/msg_7#body" || l.Kind != Content {
		t.Fatalf("label %+v", l)
	}
}

func TestJoinSender(t *testing.T) {
	sender := Label{Trust: Untrusted, Source: "mail:inbox/msg_3#from", Kind: Sender, Sensitivity: Normal}
	content := Label{Trust: Untrusted, Source: "mail:inbox/msg_7#body", Kind: Content, Sensitivity: Normal}
	if got := Join(Plan, sender); got.Kind != Sender || !got.IsUntrusted() {
		t.Fatalf("plan+sender = %+v", got)
	}
	if got := Join(sender, content); got.Kind != Content {
		t.Fatalf("sender+content = %+v", got)
	}
	if got := Join(Plan, Plan); got != Plan {
		t.Fatalf("plan+plan = %+v", got)
	}
}

func TestAnythingNotTrustedIsUntrusted(t *testing.T) {
	s := NewStore()
	r := s.Put("task_1", "x", Label{Trust: "sort-of", Source: "somewhere"})
	item, _ := s.Get("task_1", r.Handle)
	if !item.Label.IsUntrusted() || item.Label.Trust != Untrusted {
		t.Fatalf("label %+v", item.Label)
	}
}

func TestHandlesBelongToOneTask(t *testing.T) {
	s := NewStore()
	r := s.Put("task_a", "privileged memo", FromContent("docs:matter-a/memo.pdf#text", Private))
	// Another task cannot resolve it, and learns nothing about whether it exists.
	_, errOther := s.Get("task_b", r.Handle)
	_, errMissing := s.Get("task_b", "h_0000000000000000")
	if errOther == nil || errMissing == nil {
		t.Fatal("a handle resolved for a task that does not own it")
	}
	if _, _, err := Resolve(map[string]any{"body": r}, s, "task_b"); err == nil {
		t.Fatal("Resolve crossed tasks")
	}
	if _, err := s.Get("task_a", r.Handle); err != nil {
		t.Fatal(err)
	}
	// Ending a task drops what it held.
	s.Put("task_b", "other", FromContent("x", Normal))
	if n := s.Drop("task_a"); n != 1 || s.Len() != 1 {
		t.Fatalf("dropped %d, %d left", n, s.Len())
	}
	if _, err := s.Get("task_a", r.Handle); err == nil {
		t.Fatal("handle survived Drop")
	}
}

func TestDepthLimit(t *testing.T) {
	var v any = "x"
	for i := 0; i < 40; i++ {
		v = []any{v}
	}
	if _, _, err := Resolve(map[string]any{"a": v}, NewStore(), "task_1"); err == nil {
		t.Fatal("deep nesting accepted")
	}
}

func TestTakeForgetsTheHandle(t *testing.T) {
	s := NewStore()
	a := s.Put("task-1", "first", FromContent("file", Normal))
	b := s.Put("task-1", "second", FromContent("file", Normal))
	if _, err := s.Take("task-2", a.Handle); err == nil {
		t.Fatal("another task took the handle")
	}
	v, err := s.Take("task-1", a.Handle)
	if err != nil || v.Value != "first" || !v.Label.IsUntrusted() {
		t.Fatalf("%+v %v", v, err)
	}
	if _, err := s.Take("task-1", a.Handle); err == nil {
		t.Fatal("the handle was taken twice")
	}
	if _, err := s.Get("task-1", a.Handle); err == nil {
		t.Fatal("the handle still resolves")
	}
	if s.Len() != 1 || s.Drop("task-1") != 1 || s.Len() != 0 {
		t.Fatal("the other handle was disturbed")
	}
	_ = b
}
