// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"
)

// output is a buffer that can be read while the command writes to it.
type output struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (o *output) Write(p []byte) (int, error) { o.mu.Lock(); defer o.mu.Unlock(); return o.b.Write(p) }
func (o *output) String() string              { o.mu.Lock(); defer o.mu.Unlock(); return o.b.String() }

func TestCommands(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dir := filepath.Join(t.TempDir(), "wit")
	do := func(cmd string, args ...string) (string, error) {
		var out output
		err := run(ctx, cmd, append(args, "--dir", dir), &out)
		return out.String(), err
	}
	if _, err := do("status"); err == nil {
		t.Error("status of a witness that does not exist")
	}
	out, err := do("init", "--name", "witness.example")
	if err != nil || !strings.Contains(out, "witness outside witness.example+") || !strings.Contains(out, "quorum outside") {
		t.Fatalf("init: %v\n%s", err, out)
	}
	_, public, err := note.GenerateKey(rand.Reader, "box.example/activity")
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "box.pub")
	if err := os.WriteFile(file, []byte(public+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{file, public} {
		if out, err := do("add", key); err != nil || !strings.Contains(out, "countersigns box.example/activity from now on") {
			t.Errorf("add %s: %v\n%s", key, err, out)
		}
	}
	if _, err := do("add"); err == nil {
		t.Error("add without a key")
	}
	if out, err := do("status"); err != nil || !strings.Contains(out, "has not asked for a countersignature yet") {
		t.Errorf("status: %v\n%s", err, out)
	}
	if _, err := do("nosuch"); err == nil {
		t.Error("an unknown command ran")
	}

	var serving output
	done := make(chan error, 1)
	go func() { done <- run(ctx, "serve", []string{"--dir", dir, "--listen", "127.0.0.1:0"}, &serving) }()
	var address string
	for deadline := time.Now().Add(10 * time.Second); address == ""; time.Sleep(10 * time.Millisecond) {
		if m := regexp.MustCompile(`answering on ([\d.]+:\d+)`).FindStringSubmatch(serving.String()); m != nil {
			address = m[1]
		} else if time.Now().After(deadline) {
			t.Fatalf("it did not start: %s", serving.String())
		}
	}
	res, err := http.Post("http://"+address+"/add-checkpoint", "text/plain", strings.NewReader("old 0\n\nnobody.example\n"))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("status %d for a log nobody added", res.StatusCode)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("serve ended with %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not stop")
	}

	// A refusal on record is what makes status fail.
	logs, _ := filepath.Glob(filepath.Join(dir, "logs", "*.json"))
	if len(logs) != 1 {
		t.Fatalf("logs = %v", logs)
	}
	text, _ := os.ReadFile(logs[0])
	text = []byte(strings.Replace(string(text), "{", `{"refused": {"time": "2026-01-02T03:04:05Z", "why": "it offered less"},`, 1))
	if err := os.WriteFile(logs[0], text, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := do("status"); !errors.Is(err, errAttention) || !strings.Contains(out, "REFUSED since then, at 2026-01-02T03:04:05Z: it offered less") {
		t.Errorf("status: %v\n%s", err, out)
	}
}
