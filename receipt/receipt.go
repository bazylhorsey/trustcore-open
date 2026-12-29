// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

// Package receipt defines the receipt a task leaves behind and checks one.
//
// A receipt is a short statement of what a task did: which software and model
// were running, what was read, what was produced, who approved what, and
// which log records belong to it. The statement is itself a record in the
// activity log. A receipt file is that record plus a proof that the record
// is in the log (https://c2sp.org/tlog-proof), so anyone holding the box's
// public key can check it offline, without access to the box or the log.
//
// A receipt carries digests, not content. It can be handed to a client, an
// auditor or an insurer without handing over the documents behind it.
//
// This package does not depend on the code that writes the log.
package receipt

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"strconv"
	"strings"

	"filippo.io/torchwood"
	"github.com/bazylhorsey/trustcore-open/journal"
	"golang.org/x/mod/sumdb/tlog"
)

// StatementType identifies version 1 of the receipt statement.
const StatementType = "ai-receipt/v1"

// Model names the model that answered.
type Model struct {
	Name   string `json:"name"`
	Digest string `json:"digest,omitempty"` // digest of the weights, as loaded
}

// Release says what the box reported it was running.
type Release struct {
	Version string `json:"version"`          // software release on the box
	Model   *Model `json:"model,omitempty"`  // the model in use
	Policy  string `json:"policy,omitempty"` // digest of the policy in force
	Egress  string `json:"egress,omitempty"` // digest of the egress manifest in force
	Boot    string `json:"boot,omitempty"`   // digest of the measured boot state, once attested boot is in place
}

// Source is something a task read or produced, named by digest.
type Source struct {
	Ref    string `json:"ref,omitempty"` // a name; leave empty on receipts that leave the office if names are sensitive
	Digest string `json:"digest"`
}

// Approval records one yes from a person.
type Approval struct {
	By     string `json:"by"`
	Time   string `json:"time"`
	Entry  uint64 `json:"entry"`  // index of the approved record in the log
	Action string `json:"action"` // what was approved, e.g. "send mail:send"
}

// Entries commits to every activity record that belongs to the task.
type Entries struct {
	First  uint64 `json:"first"`
	Last   uint64 `json:"last"`
	Count  int    `json:"count"`
	Digest string `json:"digest"` // SHA-256 over the records' leaf hashes, in log order
}

// Statement is the content of a receipt.
type Statement struct {
	Type      string     `json:"type"`
	Time      string     `json:"time"`
	Log       string     `json:"log"`  // origin of the log this receipt lives in
	Task      string     `json:"task"` // task id
	Who       string     `json:"who,omitempty"`
	Request   string     `json:"request,omitempty"` // digest of the person's request
	Ended     string     `json:"ended,omitempty"`   // why the task ended
	Release   Release    `json:"release"`
	Sources   []Source   `json:"sources,omitempty"`
	Outputs   []Source   `json:"outputs,omitempty"`
	Approvals []Approval `json:"approvals,omitempty"`
	Entries   Entries    `json:"entries"`
}

// Roll accumulates the Entries commitment as records are appended or read.
// The zero value is ready to use.
type Roll struct {
	h     hash.Hash
	first uint64
	last  uint64
	count int
}

// Add includes the record at index with the given leaf hash. Records must be added in log order.
func (r *Roll) Add(index uint64, leaf [32]byte) {
	if r.h == nil {
		r.h = sha256.New()
		r.first = index
	}
	r.h.Write(leaf[:])
	r.last = index
	r.count++
}

// Entries returns the commitment so far.
func (r *Roll) Entries() Entries {
	if r.h == nil {
		return Entries{Digest: "sha256:" + hex.EncodeToString(sha256.New().Sum(nil))}
	}
	return Entries{First: r.first, Last: r.last, Count: r.count, Digest: "sha256:" + hex.EncodeToString(r.h.Sum(nil))}
}

// Receipt is a statement together with the proof that it is in the log.
type Receipt struct {
	Record    []byte    // the statement exactly as it appears in the log
	Statement Statement // Record, decoded
	Proof     []byte    // c2sp.org/tlog-proof@v1
}

const proofHeader = "c2sp.org/tlog-proof@v1\n"

// New pairs a statement record with its proof.
func New(record, proof []byte) (Receipt, error) {
	if bytes.ContainsAny(record, "\r\n") {
		return Receipt{}, errors.New("receipt: statement must be a single line")
	}
	var st Statement
	if err := journal.Unmarshal(record, &st); err != nil {
		return Receipt{}, fmt.Errorf("receipt: bad statement: %w", err)
	}
	if st.Type != StatementType {
		return Receipt{}, fmt.Errorf("receipt: statement type is %q, not %q", st.Type, StatementType)
	}
	if !bytes.HasPrefix(proof, []byte(proofHeader)) {
		return Receipt{}, errors.New("receipt: proof is not in c2sp.org/tlog-proof@v1 format")
	}
	return Receipt{Record: append([]byte(nil), record...), Statement: st, Proof: append([]byte(nil), proof...)}, nil
}

// Marshal renders the receipt file: the statement on the first line, an
// empty line, then the proof.
func (r Receipt) Marshal() []byte {
	var b bytes.Buffer
	b.Write(r.Record)
	b.WriteString("\n\n")
	b.Write(r.Proof)
	return b.Bytes()
}

// Parse reads a receipt file.
func Parse(data []byte) (Receipt, error) {
	record, proof, ok := bytes.Cut(data, []byte("\n\n"))
	if !ok {
		return Receipt{}, errors.New("receipt: expected a statement line, an empty line, then a proof")
	}
	return New(record, proof)
}

// Checkpoint is the signed checkpoint the proof is against, with every
// signature on it, exactly as it is in the receipt. It proves nothing until
// Verify has checked the receipt.
func (r Receipt) Checkpoint() ([]byte, error) {
	_, signed, err := splitProof(r.Proof)
	return signed, err
}

// Index is where the receipt says its statement sits in the log. Like
// Checkpoint, it is only what the receipt says until Verify has checked it.
func (r Receipt) Index() (uint64, error) {
	index, _, err := splitProof(r.Proof)
	return uint64(index), err
}

// Result is what a successful check established.
type Result struct {
	Index      int64                // where the statement sits in the log
	Checkpoint torchwood.Checkpoint // the signed log state the proof is against
}

// Verify checks the receipt against a trust policy (the box's public key and,
// optionally, witnesses). It establishes that the statement is a record of
// the named log, at the stated index, under a checkpoint signed as the policy
// requires. It does not, on its own, show that the box behaved honestly when
// it wrote the statement; see docs/threat-model.md.
func (r Receipt) Verify(policy torchwood.Policy) (Result, error) {
	if err := torchwood.VerifyProof(policy, tlog.RecordHash(r.Record), r.Proof); err != nil {
		return Result{}, fmt.Errorf("receipt: %w", err)
	}
	index, signed, err := splitProof(r.Proof)
	if err != nil {
		return Result{}, err
	}
	cp, _, err := torchwood.VerifyCheckpoint(signed, policy)
	if err != nil {
		return Result{}, fmt.Errorf("receipt: %w", err)
	}
	if r.Statement.Log != cp.Origin {
		return Result{}, fmt.Errorf("receipt: statement names log %q but the proof is for log %q", r.Statement.Log, cp.Origin)
	}
	return Result{Index: index, Checkpoint: cp}, nil
}

// splitProof returns the index and the signed checkpoint inside a tlog proof.
func splitProof(proof []byte) (int64, []byte, error) {
	head, signed, ok := bytes.Cut(proof, []byte("\n\n"))
	if !ok {
		return 0, nil, errors.New("receipt: proof has no checkpoint")
	}
	for _, line := range strings.Split(string(head), "\n") {
		if v, ok := strings.CutPrefix(line, "index "); ok {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 0 || v != strconv.FormatInt(n, 10) {
				return 0, nil, errors.New("receipt: proof has a bad index")
			}
			return n, signed, nil
		}
	}
	return 0, nil, errors.New("receipt: proof has no index")
}
