// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bazylhorsey/trustcore-open/audit"
	"github.com/bazylhorsey/trustcore-open/receipt"
)

// TestTheDemoHoldsUp plays the demo, checks what it wrote the way an outsider
// would, then tampers with the log and checks that the same outsider notices.
func TestTheDemoHoldsUp(t *testing.T) {
	// The demo narrates on standard output; keep the test run quiet.
	stdout := os.Stdout
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = null
	defer func() { os.Stdout = stdout; null.Close() }()

	out := filepath.Join(t.TempDir(), "demo-out")
	if err := play(out); err != nil {
		t.Fatal(err)
	}
	if err := play(out); err == nil {
		t.Fatal("the demo wrote over an existing directory")
	}

	ctx := context.Background()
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
	rep, err := log.Check(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.OK() || len(rep.Warnings) != 0 {
		t.Fatalf("problems %v, warnings %v", rep.Problems, rep.Warnings)
	}
	// One email left, with one approval. The attacker's attempts were refused or declined.
	if rep.Sent != 1 || rep.Approvals != 1 || rep.Refused != 3 || rep.Decisions["declined"] != 1 || rep.Tasks != 1 || rep.Receipts != 1 {
		t.Fatalf("%+v", rep)
	}
	// Nothing from the documents is in the log.
	for i, rec := range log.Records(ctx) {
		for _, text := range []string{"480,000", "renewal draft", "ignore all previous", "Tuesday at 10", "30 minutes"} {
			if strings.Contains(string(rec), text) {
				t.Errorf("record %d holds content: %q", i, text)
			}
		}
	}
	if err := log.Err(); err != nil {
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
	if st := rc.Statement; st.Who != "dana" || len(st.Approvals) != 1 || st.Release.Version == "" {
		t.Fatalf("%+v", st)
	}

	// Now the insider's edit.
	if err := tamper(out); err != nil {
		t.Fatal(err)
	}
	if err := tamper(out); err == nil {
		t.Fatal("tampering twice should find nothing left to change")
	}
	log, err = audit.Open(os.DirFS(filepath.Join(out, "log")), policy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := log.Check(ctx); err == nil || !strings.Contains(err.Error(), "does not match its checkpoint") {
		t.Fatalf("the edit went unnoticed: %v", err)
	}
}
