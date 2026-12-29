// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package service

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bazylhorsey/trustcore-open/hosttools"
)

func resuming(_ *box, c *Config) { c.Resume = true }

// copyDir copies the regular files under one directory to another.
func copyDir(t *testing.T, from, to string) {
	t.Helper()
	if err := os.RemoveAll(to); err != nil {
		t.Fatal(err)
	}
	err := filepath.WalkDir(from, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, path)
		switch {
		case d.IsDir():
			return os.MkdirAll(filepath.Join(to, rel), 0o755)
		case !d.Type().IsRegular():
			return nil // a socket
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(to, rel), data, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func (b *box) status() Status {
	var st Status
	b.do("GET", "/status", nil, &st)
	return st
}

// openAndAsk grants access, reads, and asks for an export that then waits.
func openAndAsk(b *box) (task, id string) {
	b.t.Helper()
	b.do("POST", "/grant", Grant{Request: "Summarise the run", Read: []string{"runs"}, Export: []string{"qa-review"}, Minutes: 30}, nil)
	if text, failed := b.tool("read_file", map[string]any{"path": "/runs/2026-114/readings.csv"}); failed {
		b.t.Fatal(text)
	}
	text, _ := b.tool("export_file", map[string]any{"file": "/runs/2026-114/readings.csv", "to": "qa-review"})
	return b.status().Active.Task, approvalID(b.t, text)
}

func TestAGrantSurvivesARestart(t *testing.T) {
	t.Parallel()
	for how, restart := range map[string]func(*box){
		"stopped": func(b *box) { b.stop(); b.run() },
		// The disk as it is while the service runs, which is what a power cut leaves.
		"crashed": func(b *box) {
			crash := b.dir + "-crash"
			copyDir(b.t, b.dir, crash)
			b.stop()
			copyDir(b.t, crash, b.dir)
			b.run()
		},
	} {
		t.Run(how, func(t *testing.T) {
			t.Parallel()
			b := startWith(t, resuming)
			task, id := openAndAsk(b)
			before := b.status()
			restart(b)

			after := b.status()
			if after.Active == nil || after.Active.Task != task || after.Active.Until != before.Active.Until || after.Active.Request != "Summarise the run" ||
				len(after.Pending) != 1 || after.Pending[0].ID != id || after.Pending[0].Asked != before.Pending[0].Asked {
				t.Fatalf("before %+v\nafter  %+v", before, after)
			}
			b.refused("read_file", map[string]any{"path": "/compounds/CX-4471.sdf"}, "no grant")
			var out Answer
			b.do("POST", "/approve", map[string]string{"id": id}, &out)
			if out.Status != "executed" {
				t.Fatalf("%+v", out)
			}
			var e Ended
			b.do("POST", "/end", nil, &e)
			rc, err := os.ReadFile(e.Receipt)
			if err != nil || !strings.Contains(string(rc), "files:/runs/2026-114/readings.csv") {
				t.Fatalf("the receipt leaves out what was read before the restart: %s %v", rc, err)
			}
			if rep := b.check(); rep.Resumed != 1 || len(rep.Warnings) != 0 {
				t.Fatalf("%+v", rep)
			}

			// Nothing is left for the next start to pick up.
			b.stop()
			b.run()
			if st := b.status(); st.Active != nil {
				t.Fatalf("a grant came back after it had ended: %+v", st.Active)
			}
		})
	}
}

func TestSavedStateThatDoesNotFitIsNotUsed(t *testing.T) {
	t.Parallel()
	nothing := func(b *box, why string) {
		b.t.Helper()
		b.run()
		if st := b.status(); st.Active != nil {
			b.t.Errorf("%s: a grant is active: %+v", why, st.Active)
		}
		raw := ""
		for _, rec := range b.records() {
			raw = rec
		}
		if !strings.Contains(raw, why) {
			b.t.Errorf("the log does not say why nothing was picked up (%q): %s", why, raw)
		}
		b.check()
		b.stop()
	}
	b := startWith(t, resuming)
	file, early := filepath.Join(b.dir, StateFile), b.dir+"-early"
	b.stop()
	copyDir(t, b.dir, early)
	b.run()
	openAndAsk(b)
	b.stop()
	saved, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(file); info.Mode().Perm() != 0o600 {
		t.Errorf("other accounts can read the saved state: %v", info.Mode())
	}

	// One changed byte in what was saved.
	var s sealed
	json.Unmarshal(saved, &s)
	s.Body = []byte(strings.Replace(string(s.Body), `"read"`, `"send"`, 1))
	changed, _ := json.Marshal(s)
	os.WriteFile(file, changed, 0o600)
	nothing(b, "the saved state was changed")

	// The log from before the grant, with the state from after it.
	copyDir(t, early, b.dir)
	os.WriteFile(file, saved, 0o600)
	nothing(b, "the log")

	// Turned off, a restart ends the grant, and turning it on again does not
	// bring it back.
	b = startWith(t, resuming)
	openAndAsk(b)
	b.stop()
	set := func(on bool) {
		cfg, err := LoadConfig(b.dir)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Resume = on
		text, _ := json.Marshal(cfg)
		os.WriteFile(filepath.Join(b.dir, ConfigFile), text, 0o600)
	}
	for _, on := range []bool{false, true} {
		set(on)
		b.run()
		if st := b.status(); st.Active != nil {
			t.Fatalf("resume %v: %+v", on, st.Active)
		}
		b.stop()
	}
}

func TestAWayOutThatWasRemovedStaysClosed(t *testing.T) {
	t.Parallel()
	b := startWith(t, resuming)
	openAndAsk(b)
	b.stop()
	cfg, _ := LoadConfig(b.dir)
	cfg.Queues = []hosttools.Queue{}
	text, _ := json.Marshal(cfg)
	os.WriteFile(filepath.Join(b.dir, ConfigFile), text, 0o600)
	b.run()
	if st := b.status(); st.Active == nil || len(st.Pending) != 0 {
		t.Fatalf("%+v", st)
	}
	b.refused("export_file", map[string]any{"file": "/runs/2026-114/readings.csv", "to": "qa-review"}, "no outbound queue")
	b.check()
}

// records returns the log as text, once a checkpoint covers all of it.
func (b *box) records() []string {
	b.t.Helper()
	ctx := context.Background()
	size, err := b.s.store.Size(ctx)
	if err != nil {
		b.t.Fatal(err)
	}
	var out []string
	for i := range size {
		rec, err := b.s.store.Record(ctx, i)
		if err != nil {
			b.t.Fatal(err)
		}
		out = append(out, string(rec))
	}
	return out
}
