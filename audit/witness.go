// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/note"
)

// Witnesses says whose countersignatures a checkpoint has to carry. A
// witness is a party outside the box that signs a log's checkpoint only if
// it continues the last one it signed, so its signature shows what the box's
// own cannot: that the log was not cut short, rewritten, or shown to
// different people in different versions since the witness first saw it.
type Witnesses struct {
	policy    torchwood.Policy
	addresses []string
}

// ParseWitnesses reads who has to have countersigned. The text is either one
// witness's public key, or a witness policy, which can ask for several:
//
//	witness it-provider witness.it-provider.example+1f0c63aa+BA... http://10.0.4.2:8770
//	witness auditor     witness.auditor.example+77ab0912+BC...     https://witness.auditor.example
//	group   either any it-provider auditor
//	quorum  either
//
// The policy is the one Sigsum defined, with keys in the form this software
// uses (doc/policy.md in the Go module sigsum.org/sigsum-go).
// It is the same file that tells a box which witnesses to ask.
func ParseWitnesses(text string) (*Witnesses, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil, errors.New("audit: no witness is named")
	}
	if !strings.ContainsAny(text, " \t\n") {
		text = "witness it " + text + "\nquorum it"
	}
	w := &Witnesses{}
	keys, members := map[string]bool{}, map[string]bool{}
	for line := range strings.Lines(text) {
		line, _, _ = strings.Cut(line, "#")
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		switch {
		case f[0] == "log":
			return nil, errors.New("audit: a witness policy here must not name a log; the log's key is given separately")
		case f[0] == "quorum" && len(f) == 2 && f[1] == "none":
			return nil, errors.New("audit: the witness policy says \"quorum none\", which asks for no countersignature at all")
		case f[0] == "witness" && len(f) >= 3:
			// Counted twice, one witness could make up a quorum on its own.
			// The same key can be spelled in more than one way.
			_, id, _ := strings.Cut(f[2], "+")
			_, key64, _ := strings.Cut(id, "+")
			key, err := base64.StdEncoding.DecodeString(key64)
			if err != nil {
				return nil, fmt.Errorf("audit: the key of %q in the witness policy cannot be read: %w", f[1], err)
			}
			if keys[string(key)] {
				return nil, fmt.Errorf("audit: the witness policy lists the key of %q twice", f[1])
			}
			keys[string(key)] = true
			if len(f) > 3 {
				w.addresses = append(w.addresses, f[3])
			}
		case f[0] == "group" && len(f) >= 4:
			for _, name := range f[3:] {
				if members[name] {
					return nil, fmt.Errorf("audit: the witness policy counts %q more than once", name)
				}
				members[name] = true
			}
		}
	}
	var err error
	if w.policy, err = torchwood.ParsePolicy([]byte(text)); err != nil {
		return nil, fmt.Errorf("audit: that is neither a witness's public key nor a witness policy: %w", err)
	}
	return w, nil
}

// Addresses lists where the witnesses of a policy can be reached.
func (w *Witnesses) Addresses() []string { return w.addresses }

// Policy is the requirement as a torchwood policy. It says nothing about the
// log's own signature; combine it with KeyPolicy.
func (w *Witnesses) Policy() torchwood.Policy { return w.policy }

// A Cosignature is a witness's signature that was checked.
type Cosignature struct {
	Witness string
	Time    time.Time // when it was made, by the witness's clock
}

// Check looks for the countersignatures on a signed checkpoint. It returns
// every valid one by a witness it knows, and an error unless they are
// enough. The caller must have checked the log's own signature on the same
// checkpoint.
func (w *Witnesses) Check(signed []byte) ([]Cosignature, error) {
	n, err := note.Open(signed, w.policy)
	var unverified *note.UnverifiedNoteError
	if errors.As(err, &unverified) {
		return nil, errors.New("audit: the checkpoint is not countersigned by any witness you named")
	}
	if err != nil {
		return nil, fmt.Errorf("audit: the countersignatures cannot be checked: %w", err)
	}
	cp, err := torchwood.ParseCheckpoint(n.Text)
	if err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	var out []Cosignature
	for _, s := range n.Sigs {
		t, err := torchwood.CosignatureTimestamp(s)
		if err != nil {
			return nil, fmt.Errorf("audit: %w", err)
		}
		out = append(out, Cosignature{Witness: s.Name, Time: time.Unix(t, 0).UTC()})
	}
	if err := w.policy.Check(cp.Origin, n.Sigs); err != nil {
		names := make([]string, len(out))
		for i, c := range out {
			names[i] = c.Witness
		}
		return out, fmt.Errorf("audit: only %s countersigned the checkpoint, and that is not enough for what you asked", strings.Join(names, " and "))
	}
	return out, nil
}

// OtherSigners names the signatures on a checkpoint that policy does not
// know and that were therefore not checked. Anyone can write such a line.
func OtherSigners(signed []byte, policy torchwood.Policy) []string {
	n, err := note.Open(signed, policy)
	if err != nil {
		return nil
	}
	var out []string
	for _, s := range n.UnverifiedSigs {
		out = append(out, s.Name)
	}
	return out
}
