// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

func cosigner(t *testing.T, name string) (note.Signer, string) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := torchwood.NewCosignatureSigner(name, key)
	if err != nil {
		t.Fatal(err)
	}
	return s, s.Verifier().String()
}

func TestWitnesses(t *testing.T) {
	const origin = "box.office.example/activity"
	skey, vkey, err := note.GenerateKey(rand.Reader, origin)
	if err != nil {
		t.Fatal(err)
	}
	box, _ := note.NewSigner(skey)
	one, oneKey := cosigner(t, "one.example")
	two, twoKey := cosigner(t, "two.example")
	three, threeKey := cosigner(t, "three.example")
	impostor, _ := cosigner(t, "one.example")
	text := torchwood.Checkpoint{Origin: origin, Tree: tlog.Tree{N: 0}}.String()
	sign := func(who ...note.Signer) []byte {
		out, err := note.Sign(&note.Note{Text: text}, append([]note.Signer{box}, who...)...)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	policy := "# who watches this box\nwitness one " + oneKey + " http://10.0.4.2:8770\nwitness two " + twoKey +
		" https://two.example # the auditor\nwitness three " + threeKey + "\n\n"
	twoOf := policy + "group most 2 one two three\nquorum most\n"

	for _, c := range []struct {
		what, ask string
		signed    []byte
		by        string // who is reported to have signed
		ok        bool
	}{
		{"one key, signed", oneKey, sign(one), "one.example", true},
		{"one key with a line end", oneKey + "\n", sign(one), "one.example", true},
		{"one key, not signed", oneKey, sign(), "", false},
		{"one key, signed by another", oneKey, sign(two), "", false},
		{"one key, another key under its name", oneKey, sign(impostor), "", false},
		{"two of three, all signed", twoOf, sign(one, two, three), "one.example two.example three.example", true},
		{"two of three, two signed", twoOf, sign(three, one), "three.example one.example", true},
		{"two of three, one signed", twoOf, sign(two), "two.example", false},
		{"two of three, one signed twice", twoOf, sign(two, two), "two.example", false},
		{"two of three, nobody signed", twoOf, sign(), "", false},
	} {
		w, err := ParseWitnesses(c.ask)
		if err != nil {
			t.Errorf("%s: %v", c.what, err)
			continue
		}
		got, err := w.Check(c.signed)
		var by []string
		for _, s := range got {
			by = append(by, s.Witness)
			if d := time.Since(s.Time); d < -time.Second || d > time.Minute {
				t.Errorf("%s: signed at %v", c.what, s.Time)
			}
		}
		if (err == nil) != c.ok || strings.Join(by, " ") != c.by {
			t.Errorf("%s: by %q, %v", c.what, by, err)
		}
	}

	w, err := ParseWitnesses(twoOf)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(w.Addresses(), " "); got != "http://10.0.4.2:8770 https://two.example" {
		t.Errorf("addresses = %q", got)
	}

	// A signature that was tampered with is an error, not a missing one.
	bad := sign(one)
	i := strings.LastIndex(string(bad), "=")
	bad[i-2] ^= 1
	if _, err := w.Check(bad); err == nil {
		t.Error("a broken countersignature was accepted")
	}

	// The same key with the letters of its id in upper case.
	id := len("one.example+")
	respelled := oneKey[:id] + strings.ToUpper(oneKey[id:id+8]) + oneKey[id+8:]
	for what, ask := range map[string]string{
		"nothing":                       "",
		"a log's key":                   vkey,
		"no quorum":                     policy,
		"a quorum of nobody":            policy + "quorum none",
		"a group of nobody":             policy + "group g 0 one two\nquorum g",
		"more than there are":           policy + "group g 4 one two three\nquorum g",
		"someone unknown":               policy + "quorum four",
		"a log line":                    "log " + vkey + "\n" + twoOf,
		"one witness, two names":        policy + "witness again " + oneKey + "\ngroup g 2 one again\nquorum g",
		"one witness, twice in a group": policy + "group g 2 one one\nquorum g",
		"one witness, in two groups":    policy + "group a any one\ngroup b any one two\ngroup g all a b\nquorum g",
		"one key, another spelling":     policy + "witness again " + respelled + "\ngroup g 2 one again\nquorum g",
		"a key with a wrong id":         strings.Replace(oneKey, "one.example", "won.example", 1),
		"a sentence":                    "ask the auditor",
		"a policy, half of a key":       "witness one one.example+12345678\nquorum one",
	} {
		if _, err := ParseWitnesses(ask); err == nil {
			t.Errorf("%s was accepted as witnesses", what)
		}
	}

	boxPolicy, _, err := KeyPolicy(vkey)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(OtherSigners(sign(one, two), boxPolicy), " "); got != "one.example two.example" {
		t.Errorf("other signers = %q", got)
	}
	if got := OtherSigners(sign(), boxPolicy); got != nil {
		t.Errorf("other signers on a checkpoint without any = %q", got)
	}
}

// The root of an empty log is the one no record can be checked against.
func TestAnEmptyLogHasOneRoot(t *testing.T) {
	const origin = "box.office.example/activity"
	skey, vkey, err := note.GenerateKey(rand.Reader, origin)
	if err != nil {
		t.Fatal(err)
	}
	box, _ := note.NewSigner(skey)
	policy, _, err := KeyPolicy(vkey)
	if err != nil {
		t.Fatal(err)
	}
	signed := func(tree tlog.Tree) []byte {
		out, err := note.Sign(&note.Note{Text: torchwood.Checkpoint{Origin: origin, Tree: tree}.String()}, box)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	good, bad := signed(tlog.Tree{Hash: sha256.Sum256(nil)}), signed(tlog.Tree{Hash: sha256.Sum256([]byte("x"))})
	if _, err := Open(fstest.MapFS{"checkpoint": {Data: bad}}, policy); err == nil {
		t.Error("an empty log with some other root was accepted")
	}
	l, err := Open(fstest.MapFS{"checkpoint": {Data: good}}, policy)
	if err != nil {
		t.Fatal(err)
	}
	if rep, err := l.Check(t.Context()); err != nil || !rep.OK() || rep.Size != 0 {
		t.Errorf("an empty log: %+v, %v", rep, err)
	}
	if _, err := l.Extends(t.Context(), good); err != nil {
		t.Errorf("the empty log does not continue itself: %v", err)
	}
	if _, err := l.Extends(t.Context(), bad); err == nil {
		t.Error("an older empty log with some other root was accepted")
	}
}
