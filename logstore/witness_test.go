// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package logstore

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bazylhorsey/trustcore-open/audit"
	"github.com/bazylhorsey/trustcore-open/witness"
)

// watched is a witness and a log that asks it to countersign.
type watched struct {
	t       *testing.T
	answer  atomic.Pointer[http.HandlerFunc] // set to answer in the witness's place
	policy  []byte
	insist  *audit.Witnesses
	skey    string
	asked   atomic.Int64
	witness string // directory
}

func watch(t *testing.T) *watched {
	t.Helper()
	w := &watched{t: t, witness: filepath.Join(t.TempDir(), "wit")}
	key, err := witness.Init(w.witness, "witness.example")
	if err != nil {
		t.Fatal(err)
	}
	wit, err := witness.Open(w.witness)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(wit.Close)
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w.asked.Add(1)
		if h := w.answer.Load(); h != nil {
			(*h)(rw, r)
			return
		}
		wit.ServeHTTP(rw, r)
	}))
	t.Cleanup(srv.Close)
	w.policy = []byte("witness w " + key + " " + srv.URL + "/some/path\nquorum w\n")
	if w.insist, err = audit.ParseWitnesses(string(w.policy)); err != nil {
		t.Fatal(err)
	}
	var vkey string
	if w.skey, vkey, err = GenerateKey(origin); err != nil {
		t.Fatal(err)
	}
	if _, err := witness.Add(w.witness, vkey); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *watched) instead(h http.HandlerFunc) {
	if h == nil {
		w.answer.Store(nil)
		return
	}
	w.answer.Store(&h)
}

func (w *watched) open(dir string) *Store {
	w.t.Helper()
	s, err := Open(context.Background(), dir, w.skey, Options{CheckpointInterval: 100 * time.Millisecond, Witnesses: w.policy})
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { s.Close(context.Background()) })
	return s
}

// add appends n records and returns the checkpoint that covers them.
func (w *watched) add(s *Store, n int, text string) []byte {
	w.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var last uint64
	for i := range n {
		var err error
		if last, err = s.Append(ctx, []byte(fmt.Sprintf(`{"%s":%d}`, text, i))); err != nil {
			w.t.Fatal(err)
		}
	}
	if err := s.Settle(ctx, last+1); err != nil {
		w.t.Fatal(err)
	}
	signed, _, err := s.Checkpoint(ctx)
	if err != nil {
		w.t.Fatal(err)
	}
	return signed
}

func TestCheckpointsAreCountersigned(t *testing.T) {
	w := watch(t)
	dir := filepath.Join(t.TempDir(), "log")
	s := w.open(dir)
	signed := w.add(s, 300, "n") // more than one tile, so the proofs are real ones
	if by, err := w.insist.Check(signed); err != nil || len(by) != 1 {
		t.Fatalf("by %v, %v\n%s", by, err, signed)
	}
	if st := s.Witnesses(); len(st) != 1 || st[0].Name != "witness.example" || st[0].Problem != "" || !strings.HasSuffix(st[0].Address, "/some/path") {
		t.Errorf("state = %+v", st)
	}
	p, err := s.Prove(context.Background(), 7)
	if err != nil {
		t.Fatal(err)
	}
	if _, after, _ := strings.Cut(string(p), "\n\n"); true {
		if _, err := w.insist.Check([]byte(after)); err != nil {
			t.Errorf("a proof does not carry the countersignature: %v", err)
		}
	}
	s.Close(context.Background())

	// The witness carries on where it was when the log is opened again.
	s = w.open(dir)
	if _, err := w.insist.Check(w.add(s, 1, "again")); err != nil {
		t.Error(err)
	}
}

// Whatever a witness does, the box keeps working and the log stays a good
// one. What is missing is the countersignature, and why is on record.
func TestAWitnessCannotStopTheLog(t *testing.T) {
	w := watch(t)
	s := w.open(filepath.Join(t.TempDir(), "log"))
	redirected := atomic.Bool{}
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { redirected.Store(true) }))
	defer elsewhere.Close()
	status := func(code int, kind, body string) http.HandlerFunc {
		return func(rw http.ResponseWriter, r *http.Request) {
			rw.Header().Set("Content-Type", kind)
			rw.WriteHeader(code)
			fmt.Fprint(rw, body)
		}
	}
	for _, c := range []struct {
		what   string
		answer http.HandlerFunc
		want   string
	}{
		{"unknown log", status(404, "text/plain", ""), "does not know this log"},
		{"another key", status(403, "text/plain", ""), "another key"},
		{"a bad proof", status(422, "text/plain", ""), "does not continue"},
		{"more records than there are", status(409, "text/x.tlog.size", "9000\n"), "has countersigned 9000 records"},
		{"out of order", status(503, "text/plain", ""), "status 503"},
		{"cut off", func(rw http.ResponseWriter, _ *http.Request) { panic(http.ErrAbortHandler) }, "cannot be reached"},
		{"endless", func(rw http.ResponseWriter, _ *http.Request) {
			for range 1 << 10 {
				if _, err := rw.Write(make([]byte, 1<<10)); err != nil {
					return
				}
			}
		}, "too long"},
		{"a redirect", func(rw http.ResponseWriter, r *http.Request) {
			http.Redirect(rw, r, elsewhere.URL, http.StatusTemporaryRedirect)
		}, "status 307"},
		{"a signature that is not one", status(200, "text/plain", "— witness.example AAAAAAAA\n"), ""},
		{"nonsense", status(200, "text/plain", "\n\n\n"), ""},
	} {
		w.instead(c.answer)
		signed := w.add(s, 1, "n")
		if _, err := w.insist.Check(signed); err == nil {
			t.Errorf("%s: the checkpoint counts as countersigned", c.what)
		}
		if got := s.Witnesses()[0].Problem; !strings.Contains(got, c.want) || (c.want == "") != (got == "") {
			t.Errorf("%s: problem = %q", c.what, got)
		}
		if n := strings.Count(string(signed), "— "); n != 1 {
			t.Errorf("%s: %d signatures on the checkpoint:\n%s", c.what, n, signed)
		}
	}
	if redirected.Load() {
		t.Error("the log followed a redirect to an address that is not in the policy")
	}
	w.instead(nil)
	if _, err := w.insist.Check(w.add(s, 1, "n")); err != nil {
		t.Errorf("after the witness was back: %v", err)
	}
	if got := s.Witnesses()[0].Problem; got != "" {
		t.Errorf("the problem stayed on record: %q", got)
	}
}

// The point of it all: whoever holds the box, and its key, cannot get a
// second history past the witness.
func TestAnotherHistoryIsNotCountersigned(t *testing.T) {
	w := watch(t)
	s := w.open(filepath.Join(t.TempDir(), "log"))
	if _, err := w.insist.Check(w.add(s, 5, "n")); err != nil {
		t.Fatal(err)
	}
	s.Close(context.Background())

	shorter := w.open(filepath.Join(t.TempDir(), "shorter"))
	if _, err := w.insist.Check(w.add(shorter, 3, "n")); err == nil {
		t.Error("a log with records missing was countersigned")
	}
	if got := shorter.Witnesses()[0].Problem; !strings.Contains(got, "has countersigned 5 records of this log, and there are") {
		t.Errorf("problem = %q", got)
	}
	shorter.Close(context.Background())

	longer := w.open(filepath.Join(t.TempDir(), "longer"))
	if _, err := w.insist.Check(w.add(longer, 8, "x")); err == nil {
		t.Error("a log with other records in it was countersigned")
	}
	if got := longer.Witnesses()[0].Problem; !strings.Contains(got, "does not continue the one it countersigned") {
		t.Errorf("problem = %q", got)
	}
}

func TestBadWitnessPolicy(t *testing.T) {
	skey, _, _ := GenerateKey(origin)
	if _, err := Open(context.Background(), filepath.Join(t.TempDir(), "log"), skey, Options{Witnesses: []byte("quorum nobody")}); err == nil {
		t.Error("a policy that names nobody was accepted")
	}
}
