// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bazylhorsey/trustcore-open/witness"
)

func TestWitness(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "wit")
	key, err := witness.Init(dir, "witness.example")
	if err != nil {
		t.Fatal(err)
	}
	w, err := witness.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	srv := httptest.NewServer(w)
	defer srv.Close()

	bx := newBox(t)
	public, _ := os.ReadFile(bx.keyFile)
	if _, err := witness.Add(dir, string(public)); err != nil {
		t.Fatal(err)
	}
	policy := filepath.Join(bx.dir, "witnesses.txt")
	text := "witness w " + key + " " + srv.URL + "\nquorum w\n"
	if err := os.WriteFile(policy, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	pubFile := filepath.Join(dir, witness.PublicFile)
	bx.witnesses = []byte(text)
	rc := bx.work("receipt.txt")

	const signed = "Countersigned by witness.example at 20"
	for _, arg := range []string{key, pubFile, policy} {
		code, out, _ := verify("log", bx.logDir, "--key", bx.keyFile, "--witness", arg)
		want(t, code, out, exitOK, signed, "\nOK\n")
		code, out, _ = verify("receipt", rc, "--key", bx.keyFile, "--log", bx.logDir, "--witness", arg)
		want(t, code, out, exitOK, signed, "\nOK\n")
	}
	// Without a key for it, the signature is mentioned and not relied on.
	code, out, _ := verify("log", bx.logDir, "--key", bx.keyFile)
	want(t, code, out, exitOK, "Not checked   the checkpoint also carries the name of witness.example")
	if strings.Contains(out, "Countersigned") {
		t.Errorf("a signature nobody checked is presented as one:\n%s", out)
	}
	// A second witness that never signed is missed, by name of the option.
	other, err := witness.Init(filepath.Join(t.TempDir(), "other"), "other.example")
	if err != nil {
		t.Fatal(err)
	}
	code, out, _ = verify("log", bx.logDir, "--key", bx.keyFile, "--witness", key, "--witness", other)
	want(t, code, out, exitProblem, signed, "Countersigned NOT AS YOU ASKED", "FAILED")

	// Whoever has the box can write its history again, without what they
	// would rather not have in it, and sign that with the box's own key. It
	// is a perfectly good log. The witness is the one who knows better.
	real := bx.logDir
	bx.logDir = filepath.Join(bx.dir, "rewritten")
	forged := bx.work("forged.txt")
	code, out, _ = verify("log", bx.logDir, "--key", bx.keyFile)
	want(t, code, out, exitOK, "No rule was broken", "\nOK\n")
	code, out, _ = verify("log", bx.logDir, "--key", bx.keyFile, "--witness", key)
	want(t, code, out, exitProblem, "Countersigned NOT AS YOU ASKED: the checkpoint is not countersigned by any witness you named", "No rule was broken", "FAILED")
	code, out, _ = verify("receipt", forged, "--key", bx.keyFile, "--witness", key)
	want(t, code, out, exitProblem, "NOT AS YOU ASKED", "FAILED")
	code, out, _ = verify("receipt", rc, "--key", bx.keyFile, "--witness", key, "--log", bx.logDir)
	want(t, code, out, exitProblem, "FAILED")
	_, out, _ = verify("log", bx.logDir, "--key", bx.keyFile, "--witness", key, "--json")
	var res logResult
	if err := json.Unmarshal([]byte(out), &res); err != nil || res.OK || res.Countersigned == nil || res.Countersigned.Problem == "" {
		t.Errorf("as JSON: %v\n%s", err, out)
	}
	logs, err := witness.Logs(dir)
	if err != nil || len(logs) != 1 || logs[0].Refused == nil {
		t.Errorf("the witness has no refusal on record: %+v, %v", logs, err)
	}
	_, out, _ = verify("log", real, "--key", bx.keyFile, "--witness", key, "--json")
	res = logResult{}
	if err := json.Unmarshal([]byte(out), &res); err != nil || !res.OK || len(res.Countersigned.By) != 1 || res.Countersigned.By[0].Witness != "witness.example" {
		t.Errorf("as JSON: %v\n%s", err, out)
	}

	// Someone else's name on a signature that is not theirs.
	path := filepath.Join(real, "checkpoint")
	cp, _ := os.ReadFile(path)
	lines := strings.SplitAfter(string(cp), "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, "— witness.example ") {
			lines[i] = strings.Replace(l, "witness.example", "auditor.example", 1)
		}
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "")), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ = verify("log", real, "--key", bx.keyFile, "--witness", key)
	want(t, code, out, exitProblem, "NOT AS YOU ASKED", "carries the name of auditor.example")

	code, _, errs := verify("log", real, "--key", bx.keyFile, "--witness", string(public))
	want(t, code, errs, exitUsage, "neither a witness's public key nor a witness policy")
}
