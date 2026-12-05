// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

package quarantine

import (
	"encoding/json"
	"reflect"
	"sort"
	"testing"
	"unicode/utf8"

	"github.com/bazylhorsey/trustcore-open/label"
)

// FuzzNarrow feeds Narrow whatever a reader might say. Whatever comes in, what
// crosses to the planner must be exactly the schema's fields, each one a
// listed choice, a yes or no, a number in range, or a handle to something
// stored as untrusted and cut to size. Nothing else gets through.
func FuzzNarrow(f *testing.F) {
	f.Add(`{"category":"invoice","needs_reply":true,"pages":3,"summary":"hello","mentioned_emails":["a@b.example"]}`)
	f.Add(`{"category":"URGENT","needs_reply":"yes","pages":1e300,"summary":["x"],"mentioned_emails":"a@b.example","next_action":"mail.send"}`)
	f.Add(`{"category":{"handle":"h_1"},"pages":-4.5,"summary":"é","mentioned_emails":[1,null,{"handle":"h_2"},"ok"]}`)
	f.Add(`{}`)
	f.Fuzz(func(t *testing.T, said string) {
		var raw map[string]any
		if json.Unmarshal([]byte(said), &raw) != nil {
			return
		}
		schema := Schema{
			{Name: "category", Kind: Enum, Values: []string{"other", "newsletter", "invoice"}},
			{Name: "needs_reply", Kind: Bool},
			{Name: "pages", Kind: Int, Min: 0, Max: 500},
			{Name: "summary", Kind: Text, Max: 40},
			{Name: "mentioned_emails", Kind: List, Max: 3},
		}
		store := label.NewStore()
		safe, dropped := schema.Narrow(raw, store, "task_1", "reader:m1")

		if len(safe) != len(schema) {
			t.Fatalf("the planner would see %d fields, the schema has %d: %v", len(safe), len(schema), safe)
		}
		if c, ok := safe["category"].(string); !ok || (c != "other" && c != "newsletter" && c != "invoice") {
			t.Fatalf("category crossed as %#v", safe["category"])
		}
		if _, ok := safe["needs_reply"].(bool); !ok {
			t.Fatalf("needs_reply crossed as %#v", safe["needs_reply"])
		}
		if n, ok := safe["pages"].(int); !ok || n < 0 || n > 500 {
			t.Fatalf("pages crossed as %#v", safe["pages"])
		}
		for _, name := range []string{"summary", "mentioned_emails"} {
			if safe[name] == nil {
				continue
			}
			ref, ok := safe[name].(label.Ref)
			if !ok {
				t.Fatalf("%s crossed as %#v and not as a handle", name, safe[name])
			}
			item, err := store.Get("task_1", ref.Handle)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if !item.Label.IsUntrusted() || item.Label.Source != "reader:m1#"+name {
				t.Fatalf("%s is stored with the label %+v", name, item.Label)
			}
			switch v := item.Value.(type) {
			case string:
				if name != "summary" || v == "" || len(v) > 40 {
					t.Fatalf("%s kept %d bytes of text", name, len(v))
				}
				if orig, _ := raw[name].(string); utf8.ValidString(orig) && !utf8.ValidString(v) {
					t.Fatalf("%s was cut in the middle of a character", name)
				}
			case []any:
				if name != "mentioned_emails" || len(v) == 0 || len(v) > 3 {
					t.Fatalf("%s kept %d items", name, len(v))
				}
				for _, e := range v {
					if str, ok := e.(string); !ok || len(str) > maxListItem {
						t.Fatalf("%s kept the item %#v", name, e)
					}
				}
			default:
				t.Fatalf("%s is stored as %T", name, item.Value)
			}
		}

		var want []string
		for name := range raw {
			if _, known := safe[name]; !known {
				want = append(want, name)
			}
		}
		sort.Strings(want)
		if !reflect.DeepEqual(dropped, want) {
			t.Fatalf("dropped %v, want %v", dropped, want)
		}
	})
}
