// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package audit_test

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bazylhorsey/trustcore-open/audit"
	"github.com/bazylhorsey/trustcore-open/broker"
	"github.com/bazylhorsey/trustcore-open/journal"
	"github.com/bazylhorsey/trustcore-open/logstore"
	"github.com/bazylhorsey/trustcore-open/receipt"
	"github.com/bazylhorsey/trustcore-open/simoffice"
	"github.com/bazylhorsey/trustcore-open/token"
)

const origin = "box.example-office.test/activity"

func TestMain(m *testing.M) {
	logstore.SetLibraryLogOutput(io.Discard)
	os.Exit(m.Run())
}

type box struct {
	dir   string
	vkey  string
	skey  string
	store *logstore.Store
	b     *broker.Broker
	world *simoffice.World
}

func scope(resource string, verbs ...string) token.Scope {
	return token.NewScope(resource, verbs, false, nil)
}

func newBox(t *testing.T) *box {
	t.Helper()
	bx := &box{dir: filepath.Join(t.TempDir(), "log"), world: simoffice.New()}
	var err error
	if bx.skey, bx.vkey, err = logstore.GenerateKey(origin); err != nil {
		t.Fatal(err)
	}
	bx.world.AddMessage(simoffice.Message{ID: "msg_3", From: "lena@parkconsulting.example", Subject: "Time next week?", Body: "Could we find 30 minutes?"})
	bx.world.AddFile("/Notes/acme.md", "Acme renewal notes.")
	bx.open(t)
	return bx
}

func (bx *box) open(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	var err error
	bx.store, err = logstore.Open(ctx, bx.dir, bx.skey, logstore.Options{CheckpointInterval: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	bx.b, err = broker.New(ctx, broker.Config{Log: bx.store, Origin: bx.store.Origin(), Tools: bx.world.Tools(),
		Release: receipt.Release{Version: "0.1.0"}})
	if err != nil {
		t.Fatal(err)
	}
}

// task runs one ordinary task and returns its receipt.
func (bx *box) task(t *testing.T) receipt.Receipt {
	t.Helper()
	ctx := context.Background()
	id, tok, err := bx.b.StartTask(ctx, broker.Plan{Who: "dana", Request: "Reply to Lena", Summary: "Read and reply",
		Scopes: []token.Scope{scope("mail:inbox", "list", "read"), scope("mail:send", "send"), scope("files:/Notes", "read")}})
	if err != nil {
		t.Fatal(err)
	}
	read := bx.b.Call(ctx, tok, journal.Reader, "mail", "read", map[string]any{"id": "msg_3"})
	bx.b.Call(ctx, tok, journal.Planner, "files", "read", map[string]any{"path": "/Legal/contracts.md"}) // refused
	h := read.Output["handles"].(map[string]any)
	p := bx.b.Call(ctx, tok, journal.Planner, "mail", "send", map[string]any{"to": h["from"], "subject": "Re: Time next week?", "body": "Tuesday works."})
	if out := bx.b.Approve(ctx, p.Approval, "dana"); !out.OK() {
		t.Fatalf("approve: %+v", out)
	}
	idx, err := bx.b.EndTask(ctx, id, "")
	if err != nil {
		t.Fatal(err)
	}
	rec, err := bx.store.Record(ctx, idx)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := bx.store.Prove(ctx, idx)
	if err != nil {
		t.Fatal(err)
	}
	r, err := receipt.New(rec, proof)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (bx *box) close(t *testing.T) {
	t.Helper()
	if err := bx.store.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func (bx *box) audit(t *testing.T) *audit.Log {
	t.Helper()
	policy, name, err := audit.KeyPolicy(bx.vkey)
	if err != nil || name != origin {
		t.Fatalf("KeyPolicy: %q, %v", name, err)
	}
	l, err := audit.Open(os.DirFS(bx.dir), policy)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestAHealthyLogChecksOut(t *testing.T) {
	ctx := context.Background()
	bx := newBox(t)
	r := bx.task(t)
	bx.close(t)

	l := bx.audit(t)
	rep, err := l.Check(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.OK() || len(rep.Warnings) != 0 {
		t.Fatalf("problems %v, warnings %v", rep.Problems, rep.Warnings)
	}
	if rep.Size != 11 || rep.Activity != 10 || rep.Receipts != 1 || rep.Tasks != 1 || rep.TasksEnded != 1 ||
		rep.Sent != 1 || rep.Approvals != 1 || rep.Refused != 1 {
		t.Fatalf("report: %+v", rep)
	}

	// The receipt verifies on its own, with nothing but the public key...
	policy, _, _ := audit.KeyPolicy(bx.vkey)
	parsed, err := receipt.Parse(r.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	res, err := parsed.Verify(policy)
	if err != nil || res.Index != 10 {
		t.Fatalf("receipt: %+v, %v", res, err)
	}
	// ...and against the log.
	if _, err := l.CheckReceipt(ctx, parsed); err != nil {
		t.Fatal(err)
	}
	st := parsed.Statement
	if st.Who != "dana" || len(st.Approvals) != 1 || st.Entries.Count != 9 || len(st.Sources) != 1 || len(st.Outputs) != 1 {
		t.Fatalf("statement: %+v", st)
	}
}

func TestAReceiptCannotBeAltered(t *testing.T) {
	bx := newBox(t)
	r := bx.task(t)
	bx.close(t)
	policy, _, _ := audit.KeyPolicy(bx.vkey)

	// Change who the statement says approved.
	forged := bytes.Replace(r.Marshal(), []byte(`"by":"dana"`), []byte(`"by":"sam"`), 1)
	fr, err := receipt.Parse(forged)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fr.Verify(policy); err == nil {
		t.Fatal("an altered receipt verified")
	}
	// A receipt from another box does not verify under this box's key.
	_, otherKey, _ := logstore.GenerateKey(origin)
	otherPolicy, _, _ := audit.KeyPolicy(otherKey)
	if _, err := r.Verify(otherPolicy); err == nil {
		t.Fatal("a receipt verified under the wrong key")
	}
	if _, err := receipt.Parse([]byte("not a receipt")); err == nil {
		t.Fatal("parsed junk")
	}
}

func TestTamperingWithTheFilesIsDetected(t *testing.T) {
	ctx := context.Background()
	bx := newBox(t)
	bx.task(t)
	bx.close(t)

	// Change one word in every file that holds the records. (While a bundle
	// of records is filling up, the log keeps one file per size it has been.)
	originals := map[string][]byte{}
	_ = filepath.WalkDir(filepath.Join(bx.dir, "tile", "entries"), func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte("dana approved")) {
			originals[p] = data
			if err := os.WriteFile(p, bytes.Replace(data, []byte("dana approved"), []byte("sam  approved"), 1), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return nil
	})
	if len(originals) == 0 {
		t.Fatal("no record file found")
	}
	if _, err := bx.audit(t).Check(ctx); err == nil || !strings.Contains(err.Error(), "does not match its checkpoint") {
		t.Fatalf("an edited record went unnoticed: %v", err)
	}
	for p, data := range originals {
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := bx.audit(t).Check(ctx); err != nil {
		t.Fatal(err)
	}

	// Replace the checkpoint with one signed by someone else.
	otherKey, _, _ := logstore.GenerateKey(origin)
	otherDir := filepath.Join(t.TempDir(), "other")
	other, err := logstore.Open(ctx, otherDir, otherKey, logstore.Options{CheckpointInterval: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Append(ctx, []byte(`{"forged":true}`)); err != nil {
		t.Fatal(err)
	}
	if err := other.Close(ctx); err != nil {
		t.Fatal(err)
	}
	forged, _ := os.ReadFile(filepath.Join(otherDir, "checkpoint"))
	if err := os.WriteFile(filepath.Join(bx.dir, "checkpoint"), forged, 0o644); err != nil {
		t.Fatal(err)
	}
	policy, _, _ := audit.KeyPolicy(bx.vkey)
	if _, err := audit.Open(os.DirFS(bx.dir), policy); err == nil {
		t.Fatal("a checkpoint signed by another key was accepted")
	}
}

func TestTheLogCanOnlyGrow(t *testing.T) {
	ctx := context.Background()
	bx := newBox(t)
	bx.task(t)
	bx.close(t)
	kept, err := os.ReadFile(filepath.Join(bx.dir, "checkpoint")) // the copy a customer keeps off the box
	if err != nil {
		t.Fatal(err)
	}
	snapshot := filepath.Join(t.TempDir(), "snapshot")
	if err := os.CopyFS(snapshot, os.DirFS(bx.dir)); err != nil {
		t.Fatal(err)
	}

	// The box keeps working. The newer log extends the kept checkpoint.
	bx.open(t)
	bx.task(t)
	bx.close(t)
	l := bx.audit(t)
	if l.Size() != 22 {
		t.Fatalf("size %d", l.Size())
	}
	if before, err := l.Extends(ctx, kept); err != nil || before != 11 {
		t.Fatalf("before=%d err=%v", before, err)
	}
	rep, err := l.Check(ctx)
	if err != nil || !rep.OK() || rep.Tasks != 2 || rep.Decisions[journal.Started] != 2 {
		t.Fatalf("%v %+v", err, rep)
	}
	newer, _ := os.ReadFile(filepath.Join(bx.dir, "checkpoint"))

	// Rolling the box back to the old state is caught by whoever kept the newer checkpoint.
	policy, _, _ := audit.KeyPolicy(bx.vkey)
	old, err := audit.Open(os.DirFS(snapshot), policy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Extends(ctx, newer); err == nil || !strings.Contains(err.Error(), "records were removed") {
		t.Fatalf("a rollback went unnoticed: %v", err)
	}

	// A different history of the same length, signed by the same key, is caught too.
	forkDir := filepath.Join(t.TempDir(), "fork")
	fork, err := logstore.Open(ctx, forkDir, bx.skey, logstore.Options{CheckpointInterval: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 30; i++ {
		if _, err := fork.Append(ctx, []byte(`{"type":"something-else/v1"}`)); err != nil {
			t.Fatal(err)
		}
	}
	if err := fork.Close(ctx); err != nil {
		t.Fatal(err)
	}
	forked, err := audit.Open(os.DirFS(forkDir), policy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := forked.Extends(ctx, kept); err == nil || !strings.Contains(err.Error(), "rewritten") {
		t.Fatalf("a rewritten history went unnoticed: %v", err)
	}
}

// A log keeps growing while someone checks a copy of it. Once a tile fills
// up, the writer removes the partial tiles that an older checkpoint points
// at. The reader then uses the start of the full tile, and everything is
// still checked against the signed checkpoint.
func TestACheckpointWhosePartialTilesAreGoneStillChecksOut(t *testing.T) {
	ctx := context.Background()
	bx := newBox(t)
	r := bx.task(t)
	bx.close(t)
	early, err := os.ReadFile(filepath.Join(bx.dir, "checkpoint")) // 11 records
	if err != nil {
		t.Fatal(err)
	}

	// The box works on, past the first full tile of 256 records.
	bx.open(t)
	for i := 0; i < 260; i++ {
		note, _ := journal.Encode(journal.Entry{Type: journal.EntryType, Time: journal.Stamp(time.Now()),
			Decision: journal.Note, Actor: journal.System, Reason: "still here"})
		if _, err := bx.store.Append(ctx, note); err != nil {
			t.Fatal(err)
		}
	}
	bx.close(t)
	if l := bx.audit(t); l.Size() != 272 {
		t.Fatalf("size %d", l.Size())
	}

	// What the writer's own clean-up does once the first tile is full.
	for _, dir := range []string{"tile/0/000.p", "tile/entries/000.p"} {
		if err := os.RemoveAll(filepath.Join(bx.dir, filepath.FromSlash(dir))); err != nil {
			t.Fatal(err)
		}
	}
	if rep, err := bx.audit(t).Check(ctx); err != nil || !rep.OK() {
		t.Fatalf("the grown log: %v %+v", err, rep)
	}

	// A copy whose checkpoint was taken early, and whose tiles were copied later.
	if err := os.WriteFile(filepath.Join(bx.dir, "checkpoint"), early, 0o600); err != nil {
		t.Fatal(err)
	}
	l := bx.audit(t)
	rep, err := l.Check(ctx)
	if err != nil || !rep.OK() || rep.Size != 11 || rep.Receipts != 1 {
		t.Fatalf("the early checkpoint: %v %+v", err, rep)
	}
	if _, err := l.CheckReceipt(ctx, r); err != nil {
		t.Fatal(err)
	}

	// Falling back to the full tile reads data. It does not vouch for it.
	bundle := filepath.Join(bx.dir, "tile", "entries", "000")
	data, err := os.ReadFile(bundle)
	if err != nil || !bytes.Contains(data, []byte("dana approved")) {
		t.Fatalf("full bundle: %v", err)
	}
	if err := os.WriteFile(bundle, bytes.Replace(data, []byte("dana approved"), []byte("sam  approved"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := bx.audit(t).Check(ctx); err == nil || !strings.Contains(err.Error(), "does not match its checkpoint") {
		t.Fatalf("an edited record went unnoticed: %v", err)
	}
}
