// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

package receipt

import (
	"bytes"
	"testing"

	"filippo.io/torchwood"
)

// FuzzParse feeds the receipt reader arbitrary files. A receipt comes from
// whoever wants something believed, so reading one must never crash, and a
// file that parses must survive being written out again.
func FuzzParse(f *testing.F) {
	f.Add([]byte(`{"type":"ai-receipt/v1","log":"box.test/activity","task":"task_1","entries":{"first":1,"last":5,"count":5,"digest":"sha256:00"}}` +
		"\n\nc2sp.org/tlog-proof@v1\nindex 5\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\nbox.test/activity\n9\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\n— box.test/activity AAAA\n"))
	f.Add([]byte("{}\n\nc2sp.org/tlog-proof@v1\n"))
	f.Add([]byte("\n\n"))
	f.Add([]byte(`{"type":"ai-receipt/v1"}` + "\n\nc2sp.org/tlog-proof@v1\nindex -1\n\n"))

	policy := torchwood.ThresholdPolicy(1, torchwood.OriginPolicy("box.test/activity"))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := Parse(data)
		if err != nil {
			return
		}
		again, err := Parse(r.Marshal())
		if err != nil || !bytes.Equal(again.Record, r.Record) || !bytes.Equal(again.Proof, r.Proof) {
			t.Fatalf("a parsed receipt did not survive a round trip: %v", err)
		}
		_, _ = r.Verify(policy) // must not panic
	})
}
