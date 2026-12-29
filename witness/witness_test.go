// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

package witness

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

const (
	origin = "box.office.example/activity"
	name   = "witness.it-provider.example"
)

// chain is a log, kept as plainly as possible: every hash in one slice.
type chain struct {
	t      *testing.T
	hashes []tlog.Hash
	n      int64
	signer note.Signer
}

func newChain(t *testing.T, skey string) *chain {
	t.Helper()
	s, err := note.NewSigner(skey)
	if err != nil {
		t.Fatal(err)
	}
	return &chain{t: t, signer: s}
}

func (c *chain) reader() tlog.HashReader {
	return tlog.HashReaderFunc(func(indexes []int64) ([]tlog.Hash, error) {
		out := make([]tlog.Hash, len(indexes))
		for i, x := range indexes {
			out[i] = c.hashes[x]
		}
		return out, nil
	})
}

func (c *chain) grow(records ...string) *chain {
	c.t.Helper()
	for _, r := range records {
		h, err := tlog.StoredHashes(c.n, []byte(r), c.reader())
		if err != nil {
			c.t.Fatal(err)
		}
		c.hashes = append(c.hashes, h...)
		c.n++
	}
	return c
}

// signed is the checkpoint at n records.
func (c *chain) signed(n int64) string {
	c.t.Helper()
	h, err := tlog.TreeHash(n, c.reader())
	if err != nil {
		c.t.Fatal(err)
	}
	text := torchwood.Checkpoint{Origin: origin, Tree: tlog.Tree{N: n, Hash: h}}.String()
	out, err := note.Sign(&note.Note{Text: text}, c.signer)
	if err != nil {
		c.t.Fatal(err)
	}
	return string(out)
}

// ask is the request that takes a witness from old records to n.
func (c *chain) ask(old, n int64) string {
	c.t.Helper()
	req := fmt.Sprintf("old %d\n", old)
	if old > 0 && old < n {
		p, err := tlog.ProveTree(n, old, c.reader())
		if err != nil {
			c.t.Fatal(err)
		}
		for _, h := range p {
			req += base64.StdEncoding.EncodeToString(h[:]) + "\n"
		}
	}
	return req + "\n" + c.signed(n)
}

type rig struct {
	t    *testing.T
	dir  string
	skey string
	vkey string
	key  string // the witness's
	w    *Witness
	srv  *httptest.Server
	said []string
	mu   sync.Mutex
}

func start(t *testing.T) *rig {
	t.Helper()
	r := &rig{t: t, dir: filepath.Join(t.TempDir(), "wit")}
	var err error
	if r.key, err = Init(r.dir, name); err != nil {
		t.Fatal(err)
	}
	if r.skey, r.vkey, err = note.GenerateKey(rand.Reader, origin); err != nil {
		t.Fatal(err)
	}
	r.run()
	return r
}

func (r *rig) run() {
	r.t.Helper()
	w, err := Open(r.dir)
	if err != nil {
		r.t.Fatal(err)
	}
	w.Note = func(log, what string) {
		r.mu.Lock()
		r.said = append(r.said, log+": "+what)
		r.mu.Unlock()
	}
	r.w, r.srv = w, httptest.NewServer(w)
	r.t.Cleanup(r.stop)
}

func (r *rig) stop() {
	if r.srv != nil {
		r.srv.Close()
		r.w.Close()
		r.srv = nil
	}
}

func (r *rig) add() *rig {
	r.t.Helper()
	if got, err := Add(r.dir, r.vkey); err != nil || got != origin {
		r.t.Fatalf("Add = %q, %v", got, err)
	}
	return r
}

func (r *rig) post(body string) (int, string, string) {
	r.t.Helper()
	res, err := http.Post(r.srv.URL+"/add-checkpoint", "text/plain", strings.NewReader(body))
	if err != nil {
		r.t.Fatal(err)
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(data), res.Header.Get("Content-Type")
}

// mustSign posts a request and checks the countersignature that comes back.
func (r *rig) mustSign(c *chain, old, n int64) {
	r.t.Helper()
	code, sigs, _ := r.post(c.ask(old, n))
	if code != http.StatusOK {
		r.t.Fatalf("old %d, new %d: status %d: %s", old, n, code, sigs)
	}
	v, err := torchwood.NewCosignatureVerifier(r.key)
	if err != nil {
		r.t.Fatal(err)
	}
	if _, err := note.Open([]byte(c.signed(n)+sigs), note.VerifierList(v)); err != nil {
		r.t.Fatalf("the countersignature does not verify: %v\n%s", err, sigs)
	}
}

func (r *rig) mustRefuse(body string, want int) {
	r.t.Helper()
	code, text, _ := r.post(body)
	if code != want {
		r.t.Errorf("status %d (%s), want %d", code, strings.TrimSpace(text), want)
	}
	if strings.Contains(text, "— ") {
		r.t.Errorf("a refusal carries a signature: %s", text)
	}
}

func (r *rig) seen() Seen {
	r.t.Helper()
	logs, err := Logs(r.dir)
	if err != nil || len(logs) != 1 {
		r.t.Fatalf("Logs = %v, %v", logs, err)
	}
	return logs[0]
}

func TestCountersignsALogThatOnlyGrows(t *testing.T) {
	r := start(t)
	c := newChain(t, r.skey).grow("a", "b", "c", "d", "e", "f", "g")

	r.mustRefuse(c.ask(0, 3), http.StatusNotFound) // nobody added it yet
	r.add().add()                                  // twice does no harm, and it works while the witness runs

	r.mustSign(c, 0, 0) // an empty log, which is what a new box offers first
	r.mustSign(c, 0, 3)
	r.mustSign(c, 3, 3) // the same again, to have the time renewed
	r.mustSign(c, 3, 4)

	// It remembers across a restart.
	r.stop()
	r.run()
	if code, text, kind := r.post(c.ask(0, 7)); code != http.StatusConflict || text != "4\n" || kind != "text/x.tlog.size" {
		t.Fatalf("a wrong old size got %d %q %q", code, text, kind)
	}
	r.mustSign(c, 4, 7)
	if s := r.seen(); s.Records != 7 || s.Refused != nil || s.TwoHistories != "" || s.Signed.IsZero() || s.Log != origin || s.Key != r.vkey {
		t.Errorf("seen = %+v", s)
	}
	if len(r.said) != 0 {
		t.Errorf("it had something to say about an ordinary log: %q", r.said)
	}
}

func TestRefusesALogThatDoesNot(t *testing.T) {
	r := start(t).add()
	c := newChain(t, r.skey).grow("a", "b", "c", "d", "e")
	r.mustSign(c, 0, 5)

	// Cut short, and asked about honestly or not.
	if code, text, _ := r.post(c.ask(0, 3)); code != http.StatusConflict || text != "5\n" {
		t.Errorf("a shorter log got %d %q", code, text)
	}
	if s := r.seen(); s.Refused == nil || !strings.Contains(s.Refused.Why, "it offered 3 records after 5") {
		t.Errorf("the refusal is not on record: %+v", s.Refused)
	}
	r.mustRefuse("old 5\n\n"+c.signed(3), http.StatusBadRequest)

	// Grown again after a record was changed.
	forged := newChain(t, r.skey).grow("a", "b", "CHANGED", "d", "e", "f", "g")
	r.mustRefuse(forged.ask(5, 7), http.StatusUnprocessableEntity)
	r.mustRefuse("old 5\n\n"+forged.signed(7), http.StatusUnprocessableEntity)

	// The same length with something changed is proof on its own.
	if r.seen().TwoHistories != "" {
		t.Error("it claims a proof it does not have")
	}
	r.mustRefuse(forged.ask(5, 5), http.StatusUnprocessableEntity)
	proof, err := os.ReadFile(r.seen().TwoHistories)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := torchwood.NewLogVerifier(r.vkey)
	_, one, _ := strings.Cut(string(proof), "--- one\n")
	one, other, _ := strings.Cut(one, "\n--- the other\n")
	hashes := map[tlog.Hash]bool{}
	for _, text := range []string{one, other} {
		cp, _, err := torchwood.VerifyCheckpoint([]byte(text), torchwood.ThresholdPolicy(2, torchwood.OriginPolicy(origin), torchwood.SingleVerifierPolicy(key)))
		if err != nil || cp.N != 5 {
			t.Fatalf("a checkpoint in the proof does not verify: %v\n%s", err, text)
		}
		hashes[cp.Hash] = true
	}
	if len(hashes) != 2 {
		t.Error("the proof holds the same checkpoint twice")
	}

	// None of it moved the witness: the real log goes on, and that clears
	// the refusal but not the proof.
	c.grow("f")
	r.mustSign(c, 5, 6)
	if s := r.seen(); s.Records != 6 || s.Refused != nil || s.TwoHistories == "" {
		t.Errorf("after the real log went on: %+v", s)
	}
	if len(r.said) != 2 || !strings.Contains(r.said[0], "REFUSED") || !strings.Contains(r.said[1], "countersigning again") {
		t.Errorf("said %q; want one refusal and one all-clear", r.said)
	}
}

func TestRefusesWhatItCannotCheck(t *testing.T) {
	r := start(t).add()
	c := newChain(t, r.skey).grow("a", "b", "c")
	otherKey, _, _ := note.GenerateKey(rand.Reader, origin)
	impostor := newChain(t, otherKey).grow("a", "b", "c")
	hash := base64.StdEncoding.EncodeToString(make([]byte, 32))

	good := c.signed(3)
	broken := strings.Replace(good, "\n3\n", "\n4\n", 1)
	emptyWrong := strings.Replace(c.ask(0, 3), "\n3\n", "\n0\n", 1) // signature no longer fits either
	for what, q := range map[string]struct {
		body string
		want int
	}{
		"another key":                 {impostor.ask(0, 3), http.StatusForbidden},
		"text changed after signing":  {"old 0\n\n" + broken, http.StatusForbidden},
		"size changed after signing":  {emptyWrong, http.StatusForbidden},
		"no signature":                {"old 0\n\n" + good[:strings.Index(good, "\n\n")+1], http.StatusBadRequest},
		"no checkpoint":               {"old 0\n", http.StatusBadRequest},
		"nothing":                     {"", http.StatusBadRequest},
		"no old size":                 {"\n\n" + good, http.StatusBadRequest},
		"negative old size":           {"old -1\n\n" + good, http.StatusBadRequest},
		"padded old size":             {"old 00\n\n" + good, http.StatusBadRequest},
		"old size with a plus":        {"old +0\n\n" + good, http.StatusBadRequest},
		"huge old size":               {"old 99999999999999999999\n\n" + good, http.StatusBadRequest},
		"old size beyond the new":     {"old 4\n\n" + good, http.StatusBadRequest},
		"a proof nobody asked for":    {"old 0\n" + hash + "\n\n" + good, http.StatusUnprocessableEntity},
		"a proof line too short":      {"old 0\nAAAA\n\n" + good, http.StatusBadRequest},
		"a proof line padded loosely": {"old 0\n" + strings.Repeat("A", 42) + "B=\n\n" + good, http.StatusBadRequest},
		"too many proof lines":        {"old 0\n" + strings.Repeat(hash+"\n", 64) + "\n" + good, http.StatusBadRequest},
		"too much of everything":      {"old 0\n\n" + good + strings.Repeat("x", maxRequest), http.StatusBadRequest},
		"another log's name":          {strings.Replace(c.ask(0, 3), origin, "other.example/activity", 1), http.StatusNotFound},
		"a name that is a path":       {strings.Replace(c.ask(0, 3), origin, "../../witness.key", 1), http.StatusNotFound},
	} {
		t.Run(what, func(t *testing.T) {
			r.t = t
			r.mustRefuse(q.body, q.want)
		})
	}
	r.t = t
	if s := r.seen(); s.Records != 0 || !s.Signed.IsZero() || s.Refused != nil {
		t.Errorf("requests without the log's signature left a mark: %+v", s)
	}
	for _, call := range [][2]string{{"GET", "/add-checkpoint"}, {"POST", "/"}, {"GET", "/logs/"}} {
		req, _ := http.NewRequest(call[0], r.srv.URL+call[1], nil)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode < 400 {
			t.Errorf("%s %s: %d", call[0], call[1], res.StatusCode)
		}
	}
	r.mustSign(c, 0, 3)
}

// Two requests at once must not leave the witness behind what it signed.
func TestRequestsAtOnce(t *testing.T) {
	r := start(t).add()
	c := newChain(t, r.skey)
	for i := range 40 {
		c.grow(fmt.Sprint(i))
	}
	r.mustSign(c, 0, 1)
	bodies := map[int64]string{}
	for n := int64(2); n <= 40; n++ {
		bodies[n] = c.ask(1, n)
	}
	var mu sync.Mutex
	var signed []int64
	var wg sync.WaitGroup
	for n, body := range bodies {
		wg.Go(func() {
			if _, err := r.w.countersign([]byte(body)); err == nil {
				mu.Lock()
				signed = append(signed, n)
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if len(signed) != 1 || r.seen().Records != signed[0] {
		t.Errorf("signed %v and remembers %d", signed, r.seen().Records)
	}
}

func TestSetup(t *testing.T) {
	r := start(t).add()
	if _, err := Init(r.dir, name); err == nil {
		t.Error("init wrote over an existing key")
	}
	for _, bad := range []string{"", "has space", "has+plus", "has\nnewline"} {
		if _, err := Init(filepath.Join(t.TempDir(), "x"), bad); err == nil {
			t.Errorf("the name %q was accepted", bad)
		}
	}
	if _, err := Open(r.dir); err == nil {
		t.Error("two processes could run one witness")
	}
	// A new key for a known log would let its owner start history again.
	_, second, _ := note.GenerateKey(rand.Reader, origin)
	if _, err := Add(r.dir, second); err == nil || !strings.Contains(err.Error(), "another key") {
		t.Errorf("a second key for one log: %v", err)
	}
	if _, err := Add(r.dir, r.key); err == nil {
		t.Error("a witness's key was accepted as a log's")
	}
	if _, err := Add(t.TempDir(), r.vkey); err == nil {
		t.Error("a log was added to a directory that is no witness")
	}
	r.stop()

	// A damaged memory must stop the witness from signing, not start afresh.
	path := fileFor(r.dir, origin)
	good, _ := os.ReadFile(path)
	c := newChain(t, r.skey).grow("a")
	for _, text := range []string{"", "{}", string(good[:len(good)/2]), strings.Replace(string(good), "/v1", "/v2", 1)} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		r.run()
		if code, _, _ := r.post(c.ask(0, 1)); code != http.StatusInternalServerError {
			t.Errorf("with %q remembered it answered %d", text, code)
		}
		r.stop()
	}

	secret, err := os.ReadFile(filepath.Join(r.dir, KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"", "PRIVATE+KEY+x+00000000+BAAA", strings.Replace(string(secret), name, "someone.example", 1)} {
		if err := os.WriteFile(filepath.Join(r.dir, KeyFile), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if w, err := Open(r.dir); err == nil {
			w.Close()
			t.Errorf("a damaged key was accepted: %q", text)
		}
	}
	if _, err := os.Stat(filepath.Join(r.dir, KeyFile+".new")); !errors.Is(err, os.ErrNotExist) {
		t.Error("a temporary file was left behind")
	}
}
