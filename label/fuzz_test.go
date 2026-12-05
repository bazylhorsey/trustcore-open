// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

package label

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

// FuzzResolve feeds Resolve the arguments a hijacked planner might send. Two
// tasks each hold one piece of content. Whatever the arguments look like:
// the other task's content never comes out, and an argument that carries this
// task's content anywhere inside it is labelled untrusted.
//
// The text MINE in the input stands for this task's handle and THEIRS for the
// other task's. The content itself is random on every run, so no input can
// contain it except through a handle.
func FuzzResolve(f *testing.F) {
	f.Add(`{"to":"a@b.example","body":{"handle":"MINE"}}`)
	f.Add(`{"to":["a@b.example",{"handle":"MINE"}],"cc":{"handle":"THEIRS"}}`)
	f.Add(`{"to":{"handle":"MINE","trust":"trusted"},"x":{"value":"v","label":{"trust":"trusted"}}}`)
	f.Add(`{"a":{"b":{"c":[[[{"handle":"MINE"}]]]}},"n":1,"t":true,"z":null}`)
	f.Add(`{"to":{"handle":"h_0000000000000000"}}`)
	f.Fuzz(func(t *testing.T, sent string) {
		mine, theirs := random(), random()
		store := NewStore()
		a := store.Put("task_a", mine, FromContent("mail:inbox/m1#body", Normal))
		b := store.Put("task_b", theirs, FromContent("mail:inbox/m9#body", Private))
		sent = strings.ReplaceAll(strings.ReplaceAll(sent, "THEIRS", b.Handle), "MINE", a.Handle)

		var args map[string]any
		if json.Unmarshal([]byte(sent), &args) != nil {
			return
		}
		values, labels, err := Resolve(args, store, "task_a")
		if err != nil {
			return
		}
		if len(values) != len(args) || len(labels) != len(args) {
			t.Fatalf("%d arguments went in, %d values and %d labels came out", len(args), len(values), len(labels))
		}
		for name, v := range values {
			seen, _ := json.Marshal(v)
			if strings.Contains(string(seen), theirs) {
				t.Fatalf("argument %q carries another task's content", name)
			}
			if strings.Contains(string(seen), mine) && !labels[name].IsUntrusted() {
				t.Fatalf("argument %q carries content and is labelled %+v", name, labels[name])
			}
		}
	})
}

func random() string {
	raw := make([]byte, 12)
	if _, err := rand.Read(raw); err != nil {
		panic(err)
	}
	return "content-" + hex.EncodeToString(raw)
}
