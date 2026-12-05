// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package logstore

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/tlog"
)

const origin = "box.example-office.test/activity"

func TestMain(m *testing.M) {
	SetLibraryLogOutput(io.Discard)
	os.Exit(m.Run())
}

func open(t *testing.T, dir, skey string) *Store {
	t.Helper()
	s, err := Open(context.Background(), dir, skey, Options{CheckpointInterval: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// policyFor builds the verifier-side trust policy with torchwood, which shares no code with Tessera.
func policyFor(t *testing.T, vkey string) torchwood.Policy {
	t.Helper()
	v, err := torchwood.NewLogVerifier(vkey)
	if err != nil {
		t.Fatal(err)
	}
	return torchwood.ThresholdPolicy(2, torchwood.OriginPolicy(origin), torchwood.SingleVerifierPolicy(v))
}

func TestAppendProveAndReopen(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "log")
	skey, vkey, err := GenerateKey(origin)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := PublicKey(skey); err != nil || got != vkey {
		t.Fatalf("PublicKey = %q, %v; want %q", got, err, vkey)
	}

	s := open(t, dir, skey)
	const n = 300 // more than one bundle of 256
	for i := 0; i < n; i++ {
		idx, err := s.Append(ctx, []byte(fmt.Sprintf(`{"n":%d}`, i)))
		if err != nil || idx != uint64(i) {
			t.Fatalf("append %d: index %d, %v", i, idx, err)
		}
	}
	policy := policyFor(t, vkey)
	for _, i := range []uint64{0, 1, 255, 256, 299} {
		rec, err := s.Record(ctx, i)
		if err != nil || string(rec) != fmt.Sprintf(`{"n":%d}`, i) {
			t.Fatalf("record %d = %q, %v", i, rec, err)
		}
		p, err := s.Prove(ctx, i)
		if err != nil {
			t.Fatal(err)
		}
		// The proof was produced by Tessera's code; check it with torchwood's.
		if err := torchwood.VerifyProof(policy, tlog.RecordHash(rec), p); err != nil {
			t.Fatalf("proof for %d rejected by the independent verifier: %v\n%s", i, err, p)
		}
		if err := torchwood.VerifyProof(policy, tlog.RecordHash([]byte("forged")), p); err == nil {
			t.Fatalf("proof for %d accepted a forged record", i)
		}
	}
	if err := s.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Append(ctx, []byte("{}")); err == nil {
		t.Fatal("append after close succeeded")
	}

	// The directory is private to its owner.
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("log directory mode = %v, %v", fi.Mode().Perm(), err)
	}

	// Reopen and keep going: indexes continue, old records still prove.
	s = open(t, dir, skey)
	idx, err := s.Append(ctx, []byte(`{"n":300}`))
	if err != nil || idx != n {
		t.Fatalf("append after reopen: %d, %v", idx, err)
	}
	if _, err := s.Prove(ctx, n); err != nil { // waits for a checkpoint that covers the new record
		t.Fatal(err)
	}
	p, err := s.Prove(ctx, 7)
	if err != nil {
		t.Fatal(err)
	}
	if err := torchwood.VerifyProof(policy, tlog.RecordHash([]byte(`{"n":7}`)), p); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(p), "\n301\n") {
		t.Fatalf("proof is not against the newest checkpoint:\n%s", p)
	}
	if err := s.Close(ctx); err != nil {
		t.Fatal(err)
	}

	// A different key must not be able to continue this log.
	other, _, _ := GenerateKey("someone-else.test/activity")
	if _, err := Open(ctx, dir, other, Options{}); err == nil {
		t.Fatal("opened the log under another origin")
	}
}

func TestRejectsBadRecords(t *testing.T) {
	ctx := context.Background()
	skey, _, _ := GenerateKey(origin)
	s := open(t, t.TempDir(), skey)
	defer s.Close(ctx)
	for _, rec := range [][]byte{nil, []byte("two\nlines"), make([]byte, 70000)} {
		if _, err := s.Append(ctx, rec); err == nil {
			t.Errorf("accepted a %d-byte bad record", len(rec))
		}
	}
	ctx2, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	if _, err := s.Prove(ctx2, 5); err == nil {
		t.Error("proved a record that does not exist")
	}
}
