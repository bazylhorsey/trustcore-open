// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bazylhorsey/trustcore-open/broker"
	"github.com/bazylhorsey/trustcore-open/journal"
	"github.com/bazylhorsey/trustcore-open/logstore"
	"github.com/bazylhorsey/trustcore-open/receipt"
	"github.com/bazylhorsey/trustcore-open/simoffice"
	"github.com/bazylhorsey/trustcore-open/token"
)

func TestMain(m *testing.M) {
	logstore.SetLibraryLogOutput(io.Discard)
	os.Exit(m.Run())
}

// box is a small office with a real log on disk.
type box struct {
	t       *testing.T
	dir     string // holds log/, box.pub and receipts
	logDir  string
	keyFile string
	private string
	office  *simoffice.World

	witnesses []byte // a witness policy, for a box that has one
}

func newBox(t *testing.T) *box {
	t.Helper()
	bx := &box{t: t, dir: t.TempDir(), office: simoffice.New()}
	bx.logDir, bx.keyFile = filepath.Join(bx.dir, "log"), filepath.Join(bx.dir, "box.pub")
	private, public, err := logstore.GenerateKey("box.example-office.test/activity")
	if err != nil {
		t.Fatal(err)
	}
	bx.private = private
	if err := os.WriteFile(bx.keyFile, []byte(public+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	bx.office.AddMessage(simoffice.Message{ID: "m1", From: "lena@parkconsulting.example", Subject: "Time next week?", Body: "Could we find 30 minutes?"})
	return bx
}

// work runs one task (a read, a refusal, an approved send) and returns the path of its receipt.
func (bx *box) work(name string) string {
	t := bx.t
	t.Helper()
	ctx := context.Background()
	store, err := logstore.Open(ctx, bx.logDir, bx.private, logstore.Options{CheckpointInterval: 100 * time.Millisecond, Witnesses: bx.witnesses})
	if err != nil {
		t.Fatal(err)
	}
	b, err := broker.New(ctx, broker.Config{Log: store, Origin: store.Origin(), Tools: bx.office.Tools(),
		Release: receipt.Release{Version: "0.1.0", Model: &receipt.Model{Name: "test-model", Digest: "sha256:00"}}})
	if err != nil {
		t.Fatal(err)
	}
	task, tok, err := b.StartTask(ctx, broker.Plan{Who: "dana", Request: "Reply to Lena", Summary: "Read and reply", Scopes: []token.Scope{
		token.NewScope("mail:inbox", []string{"read"}, false, nil), token.NewScope("mail:send", []string{"send"}, false, nil)}})
	if err != nil {
		t.Fatal(err)
	}
	read := b.Call(ctx, tok, journal.Reader, "mail", "read", map[string]any{"id": "m1"})
	b.Call(ctx, tok, journal.Planner, "files", "read", map[string]any{"path": "/Legal/contract.md"})
	sender := read.Output["handles"].(map[string]any)["from"]
	p := b.Call(ctx, tok, journal.Planner, "mail", "send", map[string]any{"to": sender, "subject": "Re: Time next week?", "body": "Tuesday works."})
	if out := b.Approve(ctx, p.Approval, "dana"); !out.OK() {
		t.Fatalf("approve: %+v", out)
	}
	index, err := b.EndTask(ctx, task, "")
	if err != nil {
		t.Fatal(err)
	}
	rc, err := store.Receipt(ctx, index)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(ctx); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(bx.dir, name)
	if err := os.WriteFile(path, rc.Marshal(), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// edit changes text in every file of the log that holds it.
func (bx *box) edit(old, new string) {
	bx.t.Helper()
	changed := 0
	err := filepath.WalkDir(filepath.Join(bx.logDir, "tile", "entries"), func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if out := bytes.ReplaceAll(data, []byte(old), []byte(new)); !bytes.Equal(out, data) {
			changed++
			return os.WriteFile(path, out, 0o600)
		}
		return nil
	})
	if err != nil || changed == 0 {
		bx.t.Fatalf("edit: changed %d files, err %v", changed, err)
	}
}

// verify runs the command and returns its exit status and what it printed.
func verify(args ...string) (int, string, string) {
	var out, errs bytes.Buffer
	code := run(context.Background(), args, &out, &errs)
	return code, out.String(), errs.String()
}

func want(t *testing.T, code int, out string, wantCode int, parts ...string) {
	t.Helper()
	if code != wantCode {
		t.Fatalf("exit status %d, want %d\n%s", code, wantCode, out)
	}
	for _, p := range parts {
		if !strings.Contains(out, p) {
			t.Fatalf("output lacks %q:\n%s", p, out)
		}
	}
}

func TestLog(t *testing.T) {
	bx := newBox(t)
	bx.work("first.receipt")

	code, out, _ := verify("log", bx.logDir, "--key", bx.keyFile)
	want(t, code, out, exitOK, "box.example-office.test/activity", "11 records", "1 task started, 1 ended, 1 receipt",
		"1 action sent something outside the office", "1 approval by a named person", "1 action was refused", "No rule was broken.", "\nOK\n")

	// The key may be given as text, and options may come first.
	key, _ := os.ReadFile(bx.keyFile)
	code, out, _ = verify("log", "--key", strings.TrimSpace(string(key)), bx.logDir)
	want(t, code, out, exitOK, "\nOK\n")

	// JSON for other tools.
	code, out, _ = verify("log", bx.logDir, "--key", bx.keyFile, "--json")
	var res logResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if code != exitOK || !res.OK || res.Records != 11 || res.Sent != 1 || res.Refused != 1 || len(res.Problems) != 0 {
		t.Fatalf("%d %+v", code, res)
	}
}

func TestLogRemembersAndNoticesARollback(t *testing.T) {
	bx := newBox(t)
	bx.work("first.receipt")
	kept := filepath.Join(t.TempDir(), "kept.checkpoint")

	code, out, _ := verify("log", bx.logDir, "--key", bx.keyFile, "--remember", kept)
	want(t, code, out, exitOK, "nothing to compare with yet", "keep that file away from the box")
	snapshot := filepath.Join(t.TempDir(), "snapshot")
	if err := os.CopyFS(snapshot, os.DirFS(bx.logDir)); err != nil {
		t.Fatal(err)
	}

	// The box keeps working, and the log only grows.
	bx.work("second.receipt")
	code, out, _ = verify("log", bx.logDir, "--key", bx.keyFile, "--remember", kept)
	want(t, code, out, exitOK, "22 records", "continues the state remembered", "11 records then", "nothing was changed or removed")

	// Someone puts the old log back. The file we kept says there were 22 records.
	before, _ := os.ReadFile(kept)
	code, out, _ = verify("log", snapshot, "--key", bx.keyFile, "--remember", kept)
	want(t, code, out, exitProblem, "DOES NOT MATCH", "records were removed", "FAILED")
	if after, _ := os.ReadFile(kept); !bytes.Equal(before, after) {
		t.Fatal("the remembered state was overwritten by a log that does not continue it")
	}
}

func TestLogCatchesTamperingAndTheWrongKey(t *testing.T) {
	bx := newBox(t)
	bx.work("first.receipt")

	_, other, err := logstore.GenerateKey("box.example-office.test/activity")
	if err != nil {
		t.Fatal(err)
	}
	code, out, _ := verify("log", bx.logDir, "--key", other)
	want(t, code, out, exitProblem, "cannot be trusted", "not signed by the expected key", "FAILED")

	bx.edit(`"who":"dana"`, `"who":"dave"`)
	code, out, _ = verify("log", bx.logDir, "--key", bx.keyFile)
	want(t, code, out, exitProblem, "cannot be trusted", "does not match its checkpoint", "FAILED")
	code, out, _ = verify("log", bx.logDir, "--key", bx.keyFile, "--json")
	var res logResult
	if err := json.Unmarshal([]byte(out), &res); err != nil || code != exitProblem || res.OK || res.Failure == "" {
		t.Fatalf("%d %v %+v", code, err, res)
	}
}

func TestReceipt(t *testing.T) {
	bx := newBox(t)
	path := bx.work("first.receipt")

	code, out, _ := verify("receipt", path, "--key", bx.keyFile)
	want(t, code, out, exitOK, "run for dana", "record 10 of the log", "0.1.0; model test-model (sha256:00)", "1 source", "1 output",
		`dana approved "send mail:send"`, "9 activity records", "does not by itself show that the statement is true", "\nOK\n")

	code, out, _ = verify("receipt", path, "--key", bx.keyFile, "--log", bx.logDir)
	want(t, code, out, exitOK, "Record 10 of the log is this statement", "\nOK\n")

	code, out, _ = verify("receipt", "--json", path, "--key", bx.keyFile, "--log", bx.logDir)
	var res receiptResult
	if err := json.Unmarshal([]byte(out), &res); err != nil || code != exitOK || !res.OK || res.Record != 10 || res.Who != "dana" || res.AgainstLog == nil {
		t.Fatalf("%d %v %+v", code, err, res)
	}

	// A receipt someone edited.
	data, _ := os.ReadFile(path)
	forged := filepath.Join(bx.dir, "forged.receipt")
	if err := os.WriteFile(forged, bytes.Replace(data, []byte(`"who":"dana"`), []byte(`"who":"dave"`), 1), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, _ = verify("receipt", forged, "--key", bx.keyFile)
	want(t, code, out, exitProblem, "does not check out", "FAILED")

	// A real receipt checked against the wrong box's key.
	_, other, _ := logstore.GenerateKey("box.example-office.test/activity")
	code, out, _ = verify("receipt", path, "--key", other)
	want(t, code, out, exitProblem, "does not check out", "FAILED")

	// Not a receipt.
	junk := filepath.Join(bx.dir, "junk.txt")
	os.WriteFile(junk, []byte("hello"), 0o644)
	code, out, _ = verify("receipt", junk, "--key", bx.keyFile)
	want(t, code, out, exitProblem, "not a receipt that can be checked", "FAILED")

	// A real receipt, and a log that was edited afterwards.
	bx.edit(`"who":"dana"`, `"who":"dave"`)
	code, out, _ = verify("receipt", path, "--key", bx.keyFile, "--log", bx.logDir)
	want(t, code, out, exitProblem, "The receipt does not match this log", "FAILED")
}

func TestRecords(t *testing.T) {
	bx := newBox(t)
	bx.work("first.receipt")

	code, out, _ := verify("records", bx.logDir, "--key", bx.keyFile)
	want(t, code, out, exitOK, "Records       11, each one checked", "plan approved   dana", "may read on mail:inbox",
		"denied          planner, for dana  read files:/Legal/contract.md",
		"needs approval  planner, for dana  send mail:send",
		`"lena@parkconsulting.example"   <- the sender of a message, from mail:inbox/m1#from`,
		"body     not copied: 14 bytes, sha256:", "approved        dana  send mail:send  (answers 5)",
		"receipt         for dana", "9 records (1 to 9), 1 source read, 1 output produced, 1 approval", "\nOK\n")
	// What was written and sent is not in the log, so it is not in the listing either.
	for _, secret := range []string{"Tuesday works.", "Could we find 30 minutes?", "Re: Time next week?", "Reply to Lena"} {
		if strings.Contains(out, secret) {
			t.Fatalf("the listing shows content (%q):\n%s", secret, out)
		}
	}

	// --raw prints the records themselves, one per line, and nothing else.
	code, out, errs := verify("records", bx.logDir, "--key", bx.keyFile, "--raw")
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if code != exitOK || len(lines) != 11 || errs != "" {
		t.Fatalf("status %d, %d lines, stderr %q", code, len(lines), errs)
	}
	for i, line := range lines {
		if kind := journal.TypeOf([]byte(line)); kind != journal.EntryType && kind != receipt.StatementType {
			t.Fatalf("line %d is not a record: %s", i, line)
		}
	}
	task := taskOf([]byte(lines[1]))
	if !strings.HasPrefix(task, "task_") {
		t.Fatalf("record 1 names no task: %s", lines[1])
	}

	// One task's records: everything but the record of the broker starting.
	code, out, _ = verify("records", bx.logDir, "--key", bx.keyFile, "--raw", "--task", task)
	if got := strings.Count(out, "\n"); code != exitOK || got != 10 {
		t.Fatalf("status %d, %d records of the task, want 10", code, got)
	}
	code, out, _ = verify("records", bx.logDir, "--key", bx.keyFile, "--task", "task_0000000000000000")
	want(t, code, out, exitOK, "No records to show.")

	// A log that was edited: the listing stops and says so, on either output.
	bx.edit(`"who":"dana"`, `"who":"dave"`)
	code, out, _ = verify("records", bx.logDir, "--key", bx.keyFile)
	want(t, code, out, exitProblem, "cannot be trusted", "FAILED")
	if strings.Contains(out, "dave") {
		t.Fatalf("an edited record was shown:\n%s", out)
	}
	code, out, errs = verify("records", bx.logDir, "--key", bx.keyFile, "--raw")
	if code != exitProblem || strings.Contains(out, "dave") || !strings.Contains(errs, "FAILED") {
		t.Fatalf("status %d\nstdout: %s\nstderr: %s", code, out, errs)
	}
}

func TestEgress(t *testing.T) {
	office := filepath.Join("..", "..", "egress", "testdata", "office.json")
	code, out, _ := verify("egress", office)
	want(t, code, out, exitOK, "allowlist", "4 destinations, 1 outside the office that can receive office content",
		"cloud-mail", "a person approves each use", "ports 993, 587", "sha256:", "\nOK\n")

	code, out, _ = verify("egress", office, "--allows", "updates.vendor.example:443")
	want(t, code, out, exitOK, `is allowed, by "updates"`)
	code, out, _ = verify("egress", office, "--allows", "collect.attacker.example:443")
	want(t, code, out, exitProblem, "is not on the list, so it is refused", "NOT ALLOWED")
	code, out, _ = verify("egress", office, "--allows", "updates.vendor.example:22", "--json")
	var res egressResult
	if err := json.Unmarshal([]byte(out), &res); err != nil || code != exitProblem || res.OK || res.Allowed == nil || *res.Allowed {
		t.Fatalf("%d %v %+v", code, err, res)
	}

	// A manifest that lets content out with no approval does not validate.
	data, _ := os.ReadFile(office)
	bad := filepath.Join(t.TempDir(), "bad.json")
	os.WriteFile(bad, bytes.Replace(data, []byte(`"approval": "each-time"`), []byte(`"approval": "none"`), 1), 0o644)
	code, out, _ = verify("egress", bad)
	want(t, code, out, exitProblem, "not valid", "cloud-mail", "FAILED")
}

func TestUsage(t *testing.T) {
	bx := newBox(t)
	for _, args := range [][]string{
		{},
		{"frobnicate"},
		{"log"},
		{"log", bx.dir},                       // no key
		{"log", bx.dir, "--key", bx.keyFile},  // not a log
		{"log", bx.dir, "--key", "not a key"}, // not a key
		{"log", bx.dir, bx.dir, "--key", bx.keyFile}, // two directories
		{"log", bx.dir, "--nope"},
		{"records"},
		{"records", bx.dir},                      // no key
		{"records", bx.dir, "--key", bx.keyFile}, // not a log
		{"records", bx.dir, "--key", bx.keyFile, "--raw"},
		{"receipt", "--key", bx.keyFile},
		{"receipt", filepath.Join(bx.dir, "missing"), "--key", bx.keyFile},
		{"egress"},
		{"egress", filepath.Join(bx.dir, "missing.json")},
		{"egress", bx.keyFile, "--allows", "no-port"},
	} {
		code, out, errs := verify(args...)
		if code != exitUsage || out != "" || errs == "" {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", args, code, out, errs)
		}
	}
	for _, args := range [][]string{{"help"}, {"--help"}, {"log", "--help"}, {"records", "--help"}, {"version"}} {
		if code, out, _ := verify(args...); code != exitOK || !strings.Contains(out, "trustcore-verify") {
			t.Errorf("%v: exit %d, %q", args, code, out)
		}
	}
}

// The verifier's whole point is that it does not share code with the writer.
// This fails if a change ever makes it link the library that writes the log.
func TestTheVerifierDoesNotLinkTheLogWriter(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the go command")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("the go command is not available")
	}
	out, err := exec.Command(goBin, "list", "-deps", ".").CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, dep := range strings.Fields(string(out)) {
		if strings.Contains(dep, "transparency-dev/tessera") || strings.HasSuffix(dep, "/logstore") || strings.HasSuffix(dep, "/broker") {
			t.Errorf("the verifier depends on %s", dep)
		}
	}
	if !strings.Contains(string(out), "filippo.io/torchwood") {
		t.Fatalf("unexpected dependency list:\n%s", out)
	}
}

// An agent picks the names of files. A name must not be able to change what
// an auditor reads, nor may anything in a receipt print a line of its own.
func TestNamesCannotRewriteTheOutput(t *testing.T) {
	bx := newBox(t)
	ctx := context.Background()
	store, err := logstore.Open(ctx, bx.logDir, bx.private, logstore.Options{CheckpointInterval: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	b, err := broker.New(ctx, broker.Config{Log: store, Origin: store.Origin(), Tools: bx.office.Tools()})
	if err != nil {
		t.Fatal(err)
	}
	task, tok, err := b.StartTask(ctx, broker.Plan{Who: "dana\n\nOK\n", Scopes: []token.Scope{token.NewScope("files:/Clients", []string{"read"}, false, nil)}})
	if err != nil {
		t.Fatal(err)
	}
	const name = "/Legal/\u202efdp.tcartnoc\u009b2K"
	b.Call(ctx, tok, journal.Planner, "files", "read", map[string]any{"path": name})
	index, err := b.EndTask(ctx, task, "")
	if err != nil {
		t.Fatal(err)
	}
	rc, err := store.Receipt(ctx, index)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(ctx); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(bx.dir, "odd.receipt")
	if err := os.WriteFile(path, rc.Marshal(), 0o644); err != nil {
		t.Fatal(err)
	}

	const shown = `/Legal/\u{202E}fdp.tcartnoc\u{9B}2K`
	code, out, _ := verify("records", bx.logDir, "--key", bx.keyFile)
	want(t, code, out, exitOK, shown, `dana\u{A}\u{A}OK\u{A}`)
	if strings.Count(out, "\nOK\n") != 1 || strings.ContainsAny(out, "\u202e\u009b") {
		t.Fatalf("%q", out)
	}
	code, out, _ = verify("receipt", path, "--key", bx.keyFile)
	want(t, code, out, exitOK, `dana\u{A}\u{A}OK\u{A}`)
	if strings.Count(out, "\nOK\n") != 1 {
		t.Fatalf("%q", out)
	}

	// Programs get the names as they are.
	code, out, _ = verify("records", bx.logDir, "--key", bx.keyFile, "--raw")
	want(t, code, out, exitOK, name)
}
