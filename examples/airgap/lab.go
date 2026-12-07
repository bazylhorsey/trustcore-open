// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/bazylhorsey/trustcore-open/broker"
	"github.com/bazylhorsey/trustcore-open/journal"
	"github.com/bazylhorsey/trustcore-open/policy"
	"github.com/bazylhorsey/trustcore-open/receipt"
)

// lab is the pretend machine: files in memory, and one way out.
//
// The two tools below are the whole integration. Each says what a call would
// touch (Describe) and then does it (Execute). The broker decides in between.
type lab struct {
	mu       sync.Mutex
	files    map[string]string
	outbound string   // a real directory, standing in for the transfer station
	left     []string // what was exported, in order
}

func (l *lab) tools() []broker.Tool { return []broker.Tool{files{l}, transfer{l}} }

func str(args map[string]any, key string) (string, error) {
	s, ok := args[key].(string)
	if !ok || s == "" {
		return "", fmt.Errorf("%s must be a non-empty string", key)
	}
	return s, nil
}

// cleanPath accepts only absolute, already-clean paths, so "/runs/../compounds"
// is refused and never quietly tidied into something else.
func cleanPath(p string) (string, error) {
	if !strings.HasPrefix(p, "/") || path.Clean(p) != p || strings.ContainsAny(p, "\\\x00") {
		return "", fmt.Errorf("path %q must be absolute and contain no \".\", \"..\" or empty parts", p)
	}
	return p, nil
}

func digest(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// ---- files: everything on the machine's disk

type files struct{ l *lab }

func (files) Name() string { return "files" }

func (files) Describe(verb string, args map[string]any) (broker.Action, error) {
	p, err := str(args, "path")
	if err != nil {
		return broker.Action{}, err
	}
	if p, err = cleanPath(p); err != nil {
		return broker.Action{}, err
	}
	switch verb {
	case "list", "read":
		return broker.Action{Resource: "files:" + p, Effect: policy.Read}, nil
	case "write":
		if _, ok := args["text"].(string); !ok {
			return broker.Action{}, errors.New("text must be a string")
		}
		// A write stays on the machine. "text" carries content, not a destination.
		return broker.Action{Resource: "files:" + p, Effect: policy.Write, Payload: []string{"text"},
			Preview: broker.Preview{Title: "Write " + p, Reversible: true}}, nil
	}
	return broker.Action{}, fmt.Errorf("files has no verb %q", verb)
}

func (f files) Execute(_ context.Context, verb string, args map[string]any) (broker.Result, error) {
	f.l.mu.Lock()
	defer f.l.mu.Unlock()
	p, _ := args["path"].(string)
	switch verb {
	case "list":
		names := []any{}
		for name := range f.l.files {
			if strings.HasPrefix(name, strings.TrimRight(p, "/")+"/") {
				names = append(names, name)
			}
		}
		sort.Slice(names, func(i, j int) bool { return names[i].(string) < names[j].(string) })
		return broker.Result{Output: map[string]any{"count": len(names)}, Untrusted: map[string]any{"names": names},
			Summary: fmt.Sprintf("Listed %d files in %s", len(names), p)}, nil
	case "read":
		text, ok := f.l.files[p]
		if !ok {
			return broker.Result{}, errors.New("no such file")
		}
		// What a file says is content. The broker keeps it behind a handle and
		// puts only its digest in the log.
		return broker.Result{Untrusted: map[string]any{"text": text}, Summary: "Read " + p,
			Sources: []receipt.Source{{Ref: "files:" + p, Digest: journal.Digest([]byte(text))}}}, nil
	case "write":
		text, _ := args["text"].(string)
		f.l.files[p] = text
		return broker.Result{Summary: "Wrote " + p,
			Outputs: []receipt.Source{{Ref: "files:" + p, Digest: journal.Digest([]byte(text))}}}, nil
	}
	return broker.Result{}, fmt.Errorf("files has no verb %q", verb)
}

// ---- transfer: the only way anything leaves the machine

type transfer struct{ l *lab }

func (transfer) Name() string { return "transfer" }

var queueRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)

func (t transfer) Describe(verb string, args map[string]any) (broker.Action, error) {
	if verb != "export" {
		return broker.Action{}, fmt.Errorf("transfer has no verb %q", verb)
	}
	p, err := str(args, "file")
	if err != nil {
		return broker.Action{}, err
	}
	if p, err = cleanPath(p); err != nil {
		return broker.Action{}, err
	}
	to, err := str(args, "to")
	if err != nil {
		return broker.Action{}, err
	}
	if !queueRE.MatchString(to) {
		return broker.Action{}, errors.New("to must be the name of an outbound queue")
	}

	// The person who is asked sees exactly what would leave: the file, its
	// size and its SHA-256, read here from the same bytes that would be
	// copied. No model writes any of this.
	t.l.mu.Lock()
	text, ok := t.l.files[p]
	t.l.mu.Unlock()
	size, sum := "the file does not exist", ""
	if ok {
		size, sum = fmt.Sprintf("%d bytes", len(text)), digest(text)
	}
	return broker.Action{
		// Grants are matched against this. A grant for transfer:qa-review
		// covers that queue and no other.
		Resource: "transfer:" + to,
		// Send: it leaves the machine, so it always waits for a person.
		Effect: policy.Send,
		// Exporting a file is also a read of that file, and needs its own grant.
		Also: []broker.Access{{Resource: "files:" + p, Verb: "read"}},
		Preview: broker.Preview{Title: "Export " + p + " to " + to, Reversible: false, Fields: []broker.Field{
			{Label: "File", Value: p}, {Label: "Size", Value: size},
			{Label: "SHA-256", Value: sum}, {Label: "Goes to", Value: "outbound queue " + to}}},
	}, nil
}

func (t transfer) Execute(_ context.Context, _ string, args map[string]any) (broker.Result, error) {
	t.l.mu.Lock()
	defer t.l.mu.Unlock()
	p, _ := args["file"].(string)
	to, _ := args["to"].(string)
	text, ok := t.l.files[p]
	if !ok {
		return broker.Result{}, errors.New("no such file")
	}
	dir := filepath.Join(t.l.outbound, to)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return broker.Result{}, err
	}
	if err := os.WriteFile(filepath.Join(dir, path.Base(p)), []byte(text), 0o600); err != nil {
		return broker.Result{}, err
	}
	t.l.left = append(t.l.left, p+" to "+to)
	return broker.Result{Summary: "Exported " + p + " to " + to,
		Outputs: []receipt.Source{{Ref: "transfer:" + to + "/" + path.Base(p), Digest: journal.Digest([]byte(text))}}}, nil
}
