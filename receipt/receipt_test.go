// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

package receipt

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

// tinyLog is a transparency log built in memory with golang.org/x/mod alone.
// It uses none of the library that writes the real log, which is the
// point: a receipt must check out against any correct implementation.
type tinyLog struct {
	origin string
	signer note.Signer
	policy torchwood.Policy
	hashes []tlog.Hash
	size   int64
}

func newTinyLog(t *testing.T, origin string) *tinyLog {
	t.Helper()
	skey, vkey, err := note.GenerateKey(rand.Reader, origin)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := note.NewSigner(skey)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := torchwood.NewLogVerifier(vkey)
	if err != nil {
		t.Fatal(err)
	}
	return &tinyLog{origin: origin, signer: signer,
		policy: torchwood.ThresholdPolicy(2, torchwood.OriginPolicy(origin), torchwood.SingleVerifierPolicy(verifier))}
}

func (l *tinyLog) ReadHashes(indexes []int64) ([]tlog.Hash, error) {
	out := make([]tlog.Hash, len(indexes))
	for i, x := range indexes {
		out[i] = l.hashes[x]
	}
	return out, nil
}

func (l *tinyLog) add(t *testing.T, record []byte) int64 {
	t.Helper()
	hs, err := tlog.StoredHashes(l.size, record, l)
	if err != nil {
		t.Fatal(err)
	}
	l.hashes = append(l.hashes, hs...)
	l.size++
	return l.size - 1
}

// prove returns a c2sp.org/tlog-proof for the record at index.
func (l *tinyLog) prove(t *testing.T, index int64) []byte {
	t.Helper()
	root, err := tlog.TreeHash(l.size, l)
	if err != nil {
		t.Fatal(err)
	}
	cp := torchwood.Checkpoint{Origin: l.origin, Tree: tlog.Tree{N: l.size, Hash: root}}
	signed, err := note.Sign(&note.Note{Text: cp.String()}, l.signer)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := tlog.ProveRecord(l.size, index, l)
	if err != nil {
		t.Fatal(err)
	}
	return torchwood.FormatProof(index, proof, signed)
}

func statement(t *testing.T, origin string) []byte {
	t.Helper()
	st := Statement{Type: StatementType, Time: "2027-01-15T09:00:00.000000Z", Log: origin, Task: "task_1", Who: "dana",
		Ended:     "The task finished",
		Release:   Release{Version: "0.1.0", Model: &Model{Name: "test-model", Digest: "sha256:00"}},
		Sources:   []Source{{Ref: "mail:inbox/msg_3", Digest: "sha256:aa"}},
		Approvals: []Approval{{By: "dana", Time: "2027-01-15T09:00:00.000000Z", Entry: 3, Action: "send mail:send"}},
		Entries:   Entries{First: 1, Last: 5, Count: 5, Digest: "sha256:bb"}}
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestAReceiptChecksOutAgainstAnIndependentLog(t *testing.T) {
	log := newTinyLog(t, "box.test/activity")
	for i := 0; i < 5; i++ {
		log.add(t, []byte(fmt.Sprintf(`{"type":"activity-entry/v1","n":%d}`, i)))
	}
	record := statement(t, "box.test/activity")
	index := log.add(t, record)
	for i := 0; i < 3; i++ {
		log.add(t, []byte(fmt.Sprintf(`{"type":"activity-entry/v1","later":%d}`, i)))
	}

	r, err := New(record, log.prove(t, index))
	if err != nil {
		t.Fatal(err)
	}
	// The file form survives a round trip.
	r2, err := Parse(r.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(r2.Record, r.Record) || !bytes.Equal(r2.Proof, r.Proof) || r2.Statement.Task != "task_1" {
		t.Fatal("round trip changed the receipt")
	}
	res, err := r2.Verify(log.policy)
	if err != nil {
		t.Fatal(err)
	}
	if res.Index != index || res.Checkpoint.N != 9 || res.Checkpoint.Origin != "box.test/activity" {
		t.Fatalf("%+v", res)
	}
}

func TestAReceiptThatDoesNotCheckOut(t *testing.T) {
	log := newTinyLog(t, "box.test/activity")
	log.add(t, []byte(`{"type":"activity-entry/v1"}`))
	record := statement(t, "box.test/activity")
	index := log.add(t, record)
	proof := log.prove(t, index)

	t.Run("signed by another box", func(t *testing.T) {
		other := newTinyLog(t, "box.test/activity")
		r, _ := New(record, proof)
		if _, err := r.Verify(other.policy); err == nil {
			t.Fatal("accepted under the wrong key")
		}
	})
	t.Run("statement changed after the fact", func(t *testing.T) {
		changed := bytes.Replace(record, []byte(`"dana"`), []byte(`"sam"`), 1)
		r, err := New(changed, proof)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.Verify(log.policy); err == nil {
			t.Fatal("an edited statement was accepted")
		}
	})
	t.Run("proof for a different record", func(t *testing.T) {
		r, _ := New(record, log.prove(t, 0))
		if _, err := r.Verify(log.policy); err == nil {
			t.Fatal("a proof for another record was accepted")
		}
	})
	t.Run("statement that names another log", func(t *testing.T) {
		elsewhere := newTinyLog(t, "elsewhere.test/activity")
		i := elsewhere.add(t, record) // the statement says box.test, the log is elsewhere.test
		r, _ := New(record, elsewhere.prove(t, i))
		_, err := r.Verify(elsewhere.policy)
		if err == nil || !strings.Contains(err.Error(), "names log") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("an index in another spelling", func(t *testing.T) {
		for _, other := range []string{"+1", "01", "1 "} {
			r, _ := New(record, bytes.Replace(proof, []byte("\nindex 1\n"), []byte("\nindex "+other+"\n"), 1))
			if _, err := r.Verify(log.policy); err == nil {
				t.Errorf("accepted index %q", other)
			}
		}
	})
	t.Run("not a receipt at all", func(t *testing.T) {
		for _, bad := range []string{"", "just one line", "{}\n\nc2sp.org/tlog-proof@v1\n", `{"type":"ai-receipt/v1"}` + "\n\nnot a proof"} {
			if _, err := Parse([]byte(bad)); err == nil {
				t.Errorf("accepted %q", bad)
			}
		}
		if _, err := New([]byte("{\"type\":\"ai-receipt/v1\"}\n{}"), proof); err == nil {
			t.Error("accepted a statement that is not a single line")
		}
	})
}

func TestRoll(t *testing.T) {
	var empty Roll
	if e := empty.Entries(); e.Count != 0 || !strings.HasPrefix(e.Digest, "sha256:") {
		t.Fatalf("%+v", e)
	}
	var a, b Roll
	a.Add(4, tlog.RecordHash([]byte("x")))
	a.Add(9, tlog.RecordHash([]byte("y")))
	b.Add(4, tlog.RecordHash([]byte("x")))
	b.Add(9, tlog.RecordHash([]byte("z")))
	ea, eb := a.Entries(), b.Entries()
	if ea.First != 4 || ea.Last != 9 || ea.Count != 2 {
		t.Fatalf("%+v", ea)
	}
	if ea.Digest == eb.Digest {
		t.Fatal("different records gave the same commitment")
	}
	// Reading the commitment does not disturb it.
	if a.Entries() != ea {
		t.Fatal("Entries changed the roll")
	}
}
