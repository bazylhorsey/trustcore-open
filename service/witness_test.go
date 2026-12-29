// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package service

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bazylhorsey/trustcore-open/audit"
	"github.com/bazylhorsey/trustcore-open/receipt"
	"github.com/bazylhorsey/trustcore-open/witness"
)

func TestWitness(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "wit")
	key, err := witness.Init(dir, "witness.example")
	if err != nil {
		t.Fatal(err)
	}
	wit, err := witness.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer wit.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close() // nobody answers there yet
	b := startWith(t, func(b *box, c *Config) {
		c.Witnesses = filepath.Join(filepath.Dir(b.dir), "witnesses.txt")
		if err := os.WriteFile(c.Witnesses, []byte("witness w "+key+" http://"+addr+"\nquorum w\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	})
	public, _ := os.ReadFile(filepath.Join(b.dir, PublicFile))
	insist, err := audit.ParseWitnesses(key)
	if err != nil {
		t.Fatal(err)
	}
	countersigned := func(path string) bool {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		rc, err := receipt.Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		policy, _, _ := audit.KeyPolicy(string(public))
		if _, err := rc.Verify(policy); err != nil {
			t.Fatal(err)
		}
		signed, err := rc.Checkpoint()
		if err != nil {
			t.Fatal(err)
		}
		_, err = insist.Check(signed)
		return err == nil
	}

	// Out of reach: everything works, and people are told.
	b.do("POST", "/grant", Grant{Request: "x", Read: []string{"runs"}}, nil)
	var e Ended
	b.do("POST", "/end", nil, &e)
	if countersigned(e.Receipt) || !strings.Contains(e.Missing, "cannot be reached") || !strings.Contains(e.Missing, "trustcore-broker receipt "+e.Task) {
		t.Errorf("ended = %+v", e)
	}
	if w := b.status().Witness; w == nil || w.Enough || len(w.Lines) != 1 || !strings.Contains(w.Lines[0], "witness.example did not countersign: it cannot be reached") {
		t.Errorf("status = %+v", w)
	}

	// Back, and told about this box.
	if _, err := witness.Add(dir, string(public)); err != nil {
		t.Fatal(err)
	}
	if l, err = net.Listen("tcp", addr); err != nil {
		t.Skipf("the address was taken: %v", err)
	}
	srv := &httptest.Server{Listener: l, Config: &http.Server{Handler: wit}}
	srv.Start()
	defer srv.Close()
	b.do("POST", "/grant", Grant{Request: "x", Read: []string{"runs"}}, nil)
	for deadline := time.Now().Add(10 * time.Second); !b.status().Witness.Enough; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("never countersigned: %+v", b.status().Witness)
		}
	}
	if w := b.status().Witness; !strings.Contains(w.Lines[0], "witness.example countersigned ") {
		t.Errorf("status = %+v", w)
	}
	before, _ := os.ReadFile(e.Receipt)
	var again Ended
	b.do("POST", "/receipt", map[string]string{"task": e.Task}, &again)
	after, _ := os.ReadFile(e.Receipt)
	if again.Receipt != e.Receipt || again.Missing != "" || !countersigned(e.Receipt) {
		t.Errorf("the receipt written again = %+v", again)
	}
	if one, _, _ := strings.Cut(string(before), "\n"); !strings.HasPrefix(string(after), one+"\n") {
		t.Error("writing a receipt again changed its statement")
	}
	for _, task := range []string{"", "task_nosuch", "../box", ".."} {
		if err := b.c.Do(context.Background(), "POST", "/receipt", map[string]string{"task": task}, nil); err == nil {
			t.Errorf("a receipt for %q", task)
		}
	}
	var e2 Ended
	b.do("POST", "/end", nil, &e2)
	if e2.Missing != "" || !countersigned(e2.Receipt) {
		t.Errorf("ended = %+v", e2)
	}
	b.check()
}

func TestWitnessConfiguration(t *testing.T) {
	key, err := witness.Init(filepath.Join(t.TempDir(), "wit"), "witness.example")
	if err != nil {
		t.Fatal(err)
	}
	b := start(t)
	b.stop()
	office, err := filepath.Abs("../egress/testdata/office.json")
	if err != nil {
		t.Fatal(err)
	}
	for what, c := range map[string]struct{ policy, manifest, why string }{
		"no address":              {key, "", "no witness has an address"},
		"not a policy":            {"hello there", "", "neither a witness's public key nor a witness policy"},
		"another kind of address": {"witness w " + key + " ftp://x.example\nquorum w", "", "not an http or https address"},
		"a password in it":        {"witness w " + key + " https://a:b@x.example\nquorum w", "", "not an http or https address"},
		"not in the manifest":     {"witness w " + key + " https://witness.example\nquorum w", office, "witness.example, port 443, is not in the egress manifest"},
	} {
		cfg, err := LoadConfig(b.dir)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Witnesses, cfg.EgressManifest = filepath.Join(t.TempDir(), "w.txt"), c.manifest
		if err := os.WriteFile(cfg.Witnesses, []byte(c.policy), 0o644); err != nil {
			t.Fatal(err)
		}
		text, _ := json.Marshal(cfg)
		if err := os.WriteFile(filepath.Join(b.dir, ConfigFile), text, 0o600); err != nil {
			t.Fatal(err)
		}
		s, err := Open(context.Background(), b.dir)
		if err == nil {
			s.Close(context.Background())
		}
		if err == nil || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%s: %v", what, err)
		}
	}
}

// Putting the whole disk back brings back the grant that was active then,
// with a log that agrees. Only someone outside can tell.
func TestAnOldDiskDoesNotBringAGrantBack(t *testing.T) {
	t.Parallel()
	for _, watched := range []bool{false, true} {
		dir := filepath.Join(t.TempDir(), "wit")
		key, err := witness.Init(dir, "witness.example")
		if err != nil {
			t.Fatal(err)
		}
		wit, err := witness.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer wit.Close()
		srv := httptest.NewServer(wit)
		defer srv.Close()
		b := startWith(t, func(b *box, c *Config) {
			c.Resume = true
			if watched {
				c.Witnesses = filepath.Join(filepath.Dir(b.dir), "witnesses.txt")
				if err := os.WriteFile(c.Witnesses, []byte("witness w "+key+" "+srv.URL+"\nquorum w\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			public, _ := os.ReadFile(filepath.Join(b.dir, PublicFile))
			if _, err := witness.Add(dir, string(public)); err != nil {
				t.Fatal(err)
			}
		})
		task, _ := openAndAsk(b)
		b.stop() // the last checkpoint is countersigned here
		old := b.dir + "-old"
		copyDir(t, b.dir, old)

		// The same disk picks the grant up, and it is ended.
		b.run()
		if st := b.status(); st.Active == nil || st.Active.Task != task {
			t.Fatalf("witness %v: the grant did not survive an ordinary restart: %+v", watched, st)
		}
		b.do("POST", "/end", nil, &Ended{})
		b.stop()

		copyDir(t, old, b.dir)
		b.run()
		st := b.status()
		if back := st.Active != nil; back == watched {
			t.Errorf("witness %v: after an old disk was put back, grant active = %v", watched, back)
		}
		if watched {
			recs := b.records()
			if last := recs[len(recs)-1]; !strings.Contains(last, "a witness knows a later state of this log") {
				t.Errorf("the log does not say why: %s", last)
			}
			if st.Witness.Enough || !strings.Contains(st.Witness.Lines[0], "it REFUSED: it has countersigned") {
				t.Errorf("status = %+v", st.Witness)
			}
		}
	}
}
