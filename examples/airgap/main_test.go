// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package main

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/bazylhorsey/trustcore-open/audit"
	"github.com/bazylhorsey/trustcore-open/egress"
	"github.com/bazylhorsey/trustcore-open/journal"
	"github.com/bazylhorsey/trustcore-open/receipt"
)

// aTime is a time as the log writes it.
var aTime = regexp.MustCompile(`"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z"`)

func quiet(t *testing.T) {
	stdout := os.Stdout
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = null
	t.Cleanup(func() { os.Stdout = stdout; null.Close() })
}

func open(t *testing.T, out string) *audit.Log {
	key, err := os.ReadFile(filepath.Join(out, "box.pub"))
	if err != nil {
		t.Fatal(err)
	}
	policy, name, err := audit.KeyPolicy(string(key))
	if err != nil || name != origin {
		t.Fatalf("%q %v", name, err)
	}
	log, err := audit.Open(os.DirFS(filepath.Join(out, "log")), policy)
	if err != nil {
		t.Fatal(err)
	}
	return log
}

// TestTheExampleHoldsUp plays the story, checks what it wrote the way an
// outsider would, then tampers with the log and checks that the same outsider
// notices.
func TestTheExampleHoldsUp(t *testing.T) {
	quiet(t)
	out := filepath.Join(t.TempDir(), "airgap-out")
	if err := play(out, nil); err != nil {
		t.Fatal(err)
	}
	if err := play(out, nil); err == nil {
		t.Fatal("the example wrote over an existing directory")
	}

	ctx := context.Background()
	log := open(t, out)
	rep, err := log.Check(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.OK() || len(rep.Warnings) != 0 {
		t.Fatalf("problems %v, warnings %v", rep.Problems, rep.Warnings)
	}
	// One file left, with one approval. Four attempts were refused and one declined.
	if rep.Sent != 1 || rep.Approvals != 1 || rep.Refused != 4 || rep.Decisions["declined"] != 1 || rep.Tasks != 1 || rep.Receipts != 1 {
		t.Fatalf("%+v", rep)
	}
	// Nothing the files say is in the log.
	for i, rec := range log.Records(ctx) {
		// A time such as 09:41:10.412345Z would look like the reading 0.412.
		said := aTime.ReplaceAllString(string(rec), "")
		for _, text := range []string{"0.412", "bubble", "ignore all previous", "CONFIDENTIAL", "Wells read"} {
			if strings.Contains(said, text) {
				t.Errorf("record %d holds content: %q", i, text)
			}
		}
	}
	if err := log.Err(); err != nil {
		t.Fatal(err)
	}

	// The only thing in the outbound directory is the summary, and the receipt
	// names it by the digest of the bytes that left.
	var left []string
	filepath.WalkDir(filepath.Join(out, "outbound"), func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			left = append(left, path)
		}
		return err
	})
	if len(left) != 1 || filepath.Base(left[0]) != "2026-114-summary.txt" || filepath.Base(filepath.Dir(left[0])) != "qa-review" {
		t.Fatalf("left the machine: %v", left)
	}
	exported, err := os.ReadFile(left[0])
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(out, "receipt.txt"))
	if err != nil {
		t.Fatal(err)
	}
	rc, err := receipt.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := log.CheckReceipt(ctx, rc); err != nil {
		t.Fatal(err)
	}
	st := rc.Statement
	if st.Who != "priya" || len(st.Approvals) != 1 || st.Release.Version == "" {
		t.Fatalf("%+v", st)
	}
	named := false
	for _, o := range st.Outputs {
		if o.Ref == "transfer:qa-review/2026-114-summary.txt" && o.Digest == journal.Digest(exported) {
			named = true
		}
	}
	if !named {
		t.Fatalf("the receipt does not name the exported file: %+v", st.Outputs)
	}
	// The receipt carries the digest of the air-gapped manifest in this directory.
	m, err := egress.Parse(manifestJSON)
	if err != nil || m.Mode != egress.AirGapped || len(m.Destinations) != 0 || st.Release.Egress != m.Digest() {
		t.Fatalf("%v %+v %q", err, m, st.Release.Egress)
	}

	// Now the insider's edit.
	if err := tamper(out); err != nil {
		t.Fatal(err)
	}
	if _, err := open(t, out).Check(ctx); err == nil || !strings.Contains(err.Error(), "does not match its checkpoint") {
		t.Fatalf("the edit went unnoticed: %v", err)
	}
}

// TestYouDecide plays the story with typed answers: yes to the raw readings,
// no to the summary. The log records the answers that were given, and an
// edit to them is still noticed.
func TestYouDecide(t *testing.T) {
	quiet(t)
	out := filepath.Join(t.TempDir(), "airgap-out")
	if err := play(out, bufio.NewReader(strings.NewReader("y\nno\n"))); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	rep, err := open(t, out).Check(ctx)
	if err != nil || !rep.OK() {
		t.Fatalf("%v %+v", err, rep)
	}
	if rep.Sent != 1 || rep.Approvals != 1 || rep.Decisions["declined"] != 1 {
		t.Fatalf("%+v", rep)
	}
	if _, err := os.Stat(filepath.Join(out, "outbound", "qa-review", "plate-readings.csv")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(out, "outbound", "qa-review", "2026-114-summary.txt")); err == nil {
		t.Fatal("a declined export left the machine")
	}
	if err := tamper(out); err != nil {
		t.Fatal(err)
	}
	if _, err := open(t, out).Check(ctx); err == nil {
		t.Fatal("the edit went unnoticed")
	}
}
