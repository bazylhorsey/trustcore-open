// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

package audit_test

import (
	"bytes"
	"testing"

	"github.com/bazylhorsey/trustcore-open/audit"
)

// FuzzReplay feeds the auditor logs that no honest broker would write. The
// auditor reads files produced by the very box it is checking, so it must
// never crash on them, whatever they hold.
func FuzzReplay(f *testing.F) {
	recs := healthy(f)
	f.Add(bytes.Join(recs, []byte("\n")))
	f.Add(bytes.Join(recs[:6], []byte("\n")))
	f.Add([]byte(`{"type":"activity-entry/v1","decision":"needs_approval","actor":"planner","tool":"mail","verb":"send","resource":"mail:send","effect":"send"}
{"type":"activity-entry/v1","decision":"approved","actor":"person","who":"dana","tool":"mail","verb":"send","resource":"mail:send","effect":"send","ref":0}
{"type":"activity-entry/v1","decision":"allowed","actor":"planner","tool":"mail","verb":"send","resource":"mail:send","effect":"send","ref":1}
{"type":"activity-entry/v1","decision":"executed","actor":"planner","tool":"mail","verb":"send","resource":"mail:send","effect":"send","ref":2}`))
	f.Add([]byte(`{"type":"ai-receipt/v1","task":"task_1","entries":{"first":0,"last":18446744073709551615,"count":1}}`))
	f.Add([]byte(`{"type":"activity-entry/v1","decision":"access_ended","task":"t"}` + "\n" + `{"type":"ai-receipt/v1","task":"t"}`))
	f.Add([]byte("not json\n{}\n[]\nnull\n{\"type\":7}"))

	f.Fuzz(func(t *testing.T, data []byte) {
		lines := bytes.Split(data, []byte("\n"))
		rep := audit.Replay("box.test/activity", func(yield func(int64, []byte) bool) {
			for i, l := range lines {
				if !yield(int64(i), l) {
					return
				}
			}
		})
		if rep.Records != int64(len(lines)) {
			t.Fatalf("read %d of %d records", rep.Records, len(lines))
		}
		for _, p := range append(rep.Problems, rep.Warnings...) {
			if p.Index < 0 || p.Index >= int64(len(lines)) {
				t.Fatalf("a finding points at record %d, which does not exist", p.Index)
			}
			_ = p.String()
		}
	})
}
