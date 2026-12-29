// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package hosttools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bazylhorsey/trustcore-open/broker"
	"github.com/bazylhorsey/trustcore-open/policy"
)

func setup(t *testing.T) (*Host, string) {
	t.Helper()
	base := t.TempDir()
	for _, d := range []string{"runs/2026-114", "results", "secret", "out"} {
		if err := os.MkdirAll(filepath.Join(base, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(name, text string) {
		if err := os.WriteFile(filepath.Join(base, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("runs/2026-114/readings.csv", "well,od\nA1,0.4\n")
	write("runs/2026-114/image.bin", "\xff\xfe\x00")
	write("secret/structure.sdf", "CONFIDENTIAL")
	if err := os.Symlink(filepath.Join(base, "secret", "structure.sdf"), filepath.Join(base, "runs", "link.sdf")); err != nil {
		t.Fatal(err)
	}
	h, err := Open(
		[]Folder{{Name: "runs", Path: filepath.Join(base, "runs")}, {Name: "results", Path: filepath.Join(base, "results"), Write: true}},
		[]Queue{{Name: "qa-review", Path: filepath.Join(base, "out")}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	return h, base
}

func tool(h *Host, name string) broker.Tool {
	for _, t := range h.Tools() {
		if t.Name() == name {
			return t
		}
	}
	return nil
}

func sum(s string) string {
	d := sha256.Sum256([]byte(s))
	return hex.EncodeToString(d[:])
}

func TestOpenChecksNames(t *testing.T) {
	dir := t.TempDir()
	for _, bad := range []string{"", "Runs", "a/b", "..", "a b"} {
		if _, err := Open([]Folder{{Name: bad, Path: dir}}, nil); err == nil {
			t.Errorf("folder name %q was accepted", bad)
		}
		if _, err := Open(nil, []Queue{{Name: bad, Path: dir}}); err == nil {
			t.Errorf("queue name %q was accepted", bad)
		}
	}
	if _, err := Open([]Folder{{Name: "a", Path: dir}, {Name: "a", Path: dir}}, nil); err == nil {
		t.Error("a folder listed twice was accepted")
	}
	if _, err := Open([]Folder{{Name: "a", Path: filepath.Join(dir, "missing")}}, nil); err == nil {
		t.Error("a folder that does not exist was accepted")
	}
}

func TestFilesDescribe(t *testing.T) {
	h, _ := setup(t)
	f := tool(h, "files")
	a, err := f.Describe("read", map[string]any{"path": "/runs/2026-114/readings.csv"})
	if err != nil || a.Resource != "files:/runs/2026-114/readings.csv" || a.Effect != policy.Read {
		t.Fatalf("%+v %v", a, err)
	}
	a, err = f.Describe("write", map[string]any{"path": "/results/x.txt", "text": "hi"})
	if err != nil || a.Effect != policy.Write || len(a.Payload) != 1 || a.Payload[0] != "text" {
		t.Fatalf("%+v %v", a, err)
	}
	for _, p := range []string{"", "runs/x", "/runs/../secret/structure.sdf", "/runs//x", "/runs/./x", "/nope/x", "/runs/x\x00", `/runs\x`, "/"} {
		if _, err := f.Describe("read", map[string]any{"path": p}); err == nil {
			t.Errorf("path %q was accepted", p)
		}
	}
	if _, err := f.Describe("write", map[string]any{"path": "/runs/x.txt", "text": "hi"}); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Errorf("a write to a read-only folder was described: %v", err)
	}
	if _, err := f.Describe("write", map[string]any{"path": "/results/x.txt", "text": strings.Repeat("a", MaxWrite+1)}); err == nil {
		t.Error("an oversized write was described")
	}
	if _, err := f.Describe("delete", map[string]any{"path": "/results/x.txt"}); err == nil {
		t.Error("an unknown verb was described")
	}
}

// A file reached through a link inside its folder has two names, and a call
// on one of them is a call on both.
func TestLinksInsideAFolder(t *testing.T) {
	h, base := setup(t)
	link := func(to, at string) {
		t.Helper()
		if err := os.Symlink(to, filepath.Join(base, "results", at)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(base, "results", "open", "deep"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(base, "results", "closed"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "results", "closed", "pay.csv"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	link("../closed/pay.csv", "open/file")
	link("../closed", "open/dir")
	link("../../open/dir", "open/deep/twice")
	link("../closed/new.csv", "open/nothing-there")
	link("../../secret/structure.sdf", "open/out")
	link(filepath.Join(base, "results", "closed"), "open/absolute")
	link("round", "open/round")
	link("deep/..", "open/itself")

	f := tool(h, "files")
	for p, want := range map[string]string{
		"/results":                             "",
		"/results/closed/pay.csv":              "",
		"/results/open/no-such/file":           "",
		"/results/closed/pay.csv/x":            "",
		"/results/open/file":                   "/results/closed/pay.csv",
		"/results/open/dir":                    "/results/closed",
		"/results/open/dir/pay.csv":            "/results/closed/pay.csv",
		"/results/open/deep/twice/pay.csv":     "/results/closed/pay.csv",
		"/results/open/deep/twice/other/a.csv": "/results/closed/other/a.csv",
		"/results/open/nothing-there":          "/results/closed/new.csv",
		"/results/open/itself/x":               "/results/open/x",
	} {
		for _, verb := range []string{"list", "read", "write"} {
			a, err := f.Describe(verb, map[string]any{"path": p, "text": "x"})
			if err != nil || a.Resource != "files:"+p || (want == "") != (len(a.Also) == 0) ||
				want != "" && a.Also[0] != (broker.Access{Resource: "files:" + want, Verb: verb}) {
				t.Errorf("%s %s: %+v, %v, want also %q", verb, p, a, err, want)
			}
		}
	}
	a, err := tool(h, "transfer").Describe("export", map[string]any{"file": "/results/open/file", "to": "qa-review", "sha256": sum("x")})
	if err != nil || len(a.Also) != 2 || a.Also[0].Resource != "files:/results/open/file" || a.Also[1] != (broker.Access{Resource: "files:/results/closed/pay.csv", Verb: "read"}) {
		t.Errorf("export through a link: %+v, %v", a, err)
	}
	for p, want := range map[string]string{
		"/results/open/out":        "outside its folder",
		"/results/open/absolute/x": "outside its folder",
		"/results/open/round":      "too many links",
	} {
		if a, err := f.Describe("read", map[string]any{"path": p}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %+v, %v, want %q", p, a, err, want)
		}
	}
}

// Where the disk does not care how a name is spelled, the tool does.
func TestSpelling(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "Payroll", "2026"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Payroll", "Été.csv"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := os.Stat(filepath.Join(dir, "pAYROLL"))
	folds := err == nil
	h, err := Open([]Folder{{Name: "finance", Path: dir, Write: true}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	f := tool(h, "files")
	for _, p := range []string{"/finance/Payroll", "/finance/Payroll/2026", "/finance/Payroll/Été.csv", "/finance/Payroll/new.csv"} {
		if _, err := f.Describe("write", map[string]any{"path": p, "text": "x"}); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	if !folds {
		t.Skip("this disk tells upper and lower case apart")
	}
	for p, want := range map[string]string{
		"/finance/payroll":         "/finance/Payroll",
		"/finance/PAYROLL/2026":    "/finance/Payroll/2026",
		"/finance/Payroll/été.csv": "/finance/Payroll/Été.csv",
		"/finance/payroll/new.csv": "/finance/Payroll/new.csv",
	} {
		a, err := f.Describe("write", map[string]any{"path": p, "text": "x"})
		if err != nil || len(a.Also) != 1 || a.Also[0] != (broker.Access{Resource: "files:" + want, Verb: "write"}) {
			t.Errorf("%s reaches %s and does not say so: %+v, %v", p, want, a, err)
		}
	}
}

func TestFilesExecute(t *testing.T) {
	h, base := setup(t)
	f := tool(h, "files")
	ctx := context.Background()

	r, err := f.Execute(ctx, "read", map[string]any{"path": "/runs/2026-114/readings.csv"})
	if err != nil || r.Untrusted["text"] != "well,od\nA1,0.4\n" || len(r.Sources) != 1 || r.Sources[0].Digest != "sha256:"+sum("well,od\nA1,0.4\n") {
		t.Fatalf("%+v %v", r, err)
	}
	if strings.Contains(r.Summary, "0.4") {
		t.Error("the summary quotes content")
	}
	r, err = f.Execute(ctx, "list", map[string]any{"path": "/runs"})
	if err != nil || r.Output["count"] != 2 {
		t.Fatalf("%+v %v", r, err)
	}
	if names := r.Untrusted["names"].([]any); len(names) != 2 || names[0] != "2026-114/" || names[1] != "link.sdf" {
		t.Fatalf("%v", names)
	}

	// A link that points out of the folder is not followed, and the error
	// names no real path.
	_, err = f.Execute(ctx, "read", map[string]any{"path": "/runs/link.sdf"})
	if err == nil || strings.Contains(err.Error(), base) {
		t.Fatalf("a link out of the folder: %v", err)
	}
	if _, err := f.Execute(ctx, "read", map[string]any{"path": "/runs/2026-114/image.bin"}); err == nil {
		t.Error("a binary file was returned as text")
	}
	if _, err := f.Execute(ctx, "read", map[string]any{"path": "/runs/2026-114"}); err == nil {
		t.Error("a folder was read as a file")
	}
	if _, err := f.Execute(ctx, "read", map[string]any{"path": "/runs/missing.csv"}); err == nil || strings.Contains(err.Error(), base) {
		t.Errorf("a missing file: %v", err)
	}
	big := filepath.Join(base, "runs", "big.txt")
	if err := os.WriteFile(big, []byte(strings.Repeat("a", MaxRead+1)), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Execute(ctx, "read", map[string]any{"path": "/runs/big.txt"}); err == nil {
		t.Error("an oversized file was read")
	}

	r, err = f.Execute(ctx, "write", map[string]any{"path": "/results/2026/summary.txt", "text": "pass"})
	if err != nil || len(r.Outputs) != 1 || r.Outputs[0].Digest != "sha256:"+sum("pass") {
		t.Fatalf("%+v %v", r, err)
	}
	if got, _ := os.ReadFile(filepath.Join(base, "results", "2026", "summary.txt")); string(got) != "pass" {
		t.Fatalf("%q", got)
	}
}

func TestExport(t *testing.T) {
	h, base := setup(t)
	x := tool(h, "transfer")
	ctx := context.Background()
	const text = "well,od\nA1,0.4\n"
	args := map[string]any{"file": "/runs/2026-114/readings.csv", "to": "qa-review", "sha256": sum(text), "bytes": float64(len(text))}

	a, err := x.Describe("export", args)
	if err != nil {
		t.Fatal(err)
	}
	if a.Resource != "transfer:qa-review" || a.Effect != policy.Send || len(a.Also) != 1 ||
		a.Also[0] != (broker.Access{Resource: "files:/runs/2026-114/readings.csv", Verb: "read"}) {
		t.Fatalf("%+v", a)
	}
	shown := ""
	for _, f := range a.Preview.Fields {
		shown += f.Label + "=" + f.Value + ";"
	}
	if !strings.Contains(shown, "SHA-256="+sum(text)) || !strings.Contains(shown, "Size=15 bytes") {
		t.Fatalf("the preview does not show what would leave: %s", shown)
	}
	one := map[string]any{"file": "/runs/2026-114/x", "to": "qa-review", "sha256": sum("x"), "bytes": float64(1)}
	if a, err := x.Describe("export", one); err != nil || !slices.Contains(a.Preview.Fields, broker.Field{Label: "Size", Value: "1 byte"}) {
		t.Fatalf("one byte: %+v %v", a.Preview.Fields, err)
	}
	for name, bad := range map[string]map[string]any{
		"no digest":     {"file": "/runs/2026-114/readings.csv", "to": "qa-review"},
		"short digest":  {"file": "/runs/2026-114/readings.csv", "to": "qa-review", "sha256": "abc"},
		"unknown queue": {"file": "/runs/2026-114/readings.csv", "to": "vendor", "sha256": sum(text)},
		"queue as path": {"file": "/runs/2026-114/readings.csv", "to": "../x", "sha256": sum(text)},
		"bad file":      {"file": "/runs/../secret/structure.sdf", "to": "qa-review", "sha256": sum(text)},
	} {
		if _, err := x.Describe("export", bad); err == nil {
			t.Errorf("%s: described", name)
		}
	}

	// The file changes after it was described: nothing is exported, and no
	// partial file is left behind.
	path := filepath.Join(base, "runs", "2026-114", "readings.csv")
	if err := os.WriteFile(path, []byte(text+"A2,9.9\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := x.Execute(ctx, "export", args); err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatalf("changed bytes were exported: %v", err)
	}
	if left, _ := os.ReadDir(filepath.Join(base, "out")); len(left) != 0 {
		t.Fatalf("left in the queue: %v", left)
	}

	// Unchanged: it is exported, and the result names the bytes that left.
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := x.Execute(ctx, "export", args)
	if err != nil || len(r.Outputs) != 1 || r.Outputs[0].Ref != "transfer:qa-review/readings.csv" || r.Outputs[0].Digest != "sha256:"+sum(text) {
		t.Fatalf("%+v %v", r, err)
	}
	if got, _ := os.ReadFile(filepath.Join(base, "out", "readings.csv")); string(got) != text {
		t.Fatalf("%q", got)
	}
	// A second export of the same name does not overwrite the first.
	if _, err := x.Execute(ctx, "export", args); err == nil || !strings.Contains(err.Error(), "already waiting") {
		t.Fatalf("overwrote a waiting file: %v", err)
	}

	// A link out of the folder is not exported either.
	link := map[string]any{"file": "/runs/link.sdf", "to": "qa-review", "sha256": sum("CONFIDENTIAL")}
	if _, err := x.Execute(ctx, "export", link); err == nil {
		t.Fatal("a link out of the folder was exported")
	}
	if _, _, err := h.Digest("/runs/link.sdf"); err == nil {
		t.Fatal("a link out of the folder was hashed")
	}
	if got, n, err := h.Digest("/runs/2026-114/readings.csv"); err != nil || got != sum(text) || n != int64(len(text)) {
		t.Fatalf("%s %d %v", got, n, err)
	}
}
