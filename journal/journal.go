// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

// Package journal defines the activity log's record format and the small
// interface the broker writes it through.
//
// The log is a transparency log: an append-only Merkle tree with signed
// checkpoints (https://c2sp.org/tlog-checkpoint). Each record is one line of
// JSON, and the exact bytes of that line are the leaf of the tree. A verifier
// never re-encodes a record; it hashes the bytes it was given. That removes a
// whole class of "same data, different hash" problems.
//
// The log records what was done, by whom, under which grant and with which
// decision. It names what was touched and where things went. It does not copy
// what was in them: the text of a message, a file or a page, and the body of
// anything written or sent, appear only as digests. The log is therefore not
// a second copy of the office's documents, and it can be handed to someone
// outside the office to check. See Loggable for the exact rule.
package journal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/bazylhorsey/trustcore-open/label"
	"golang.org/x/mod/sumdb/tlog"
)

// EntryType identifies version 1 of the activity record format.
const EntryType = "activity-entry/v1"

// MaxRecord is the largest record the log accepts, in bytes. The tile format
// (https://c2sp.org/tlog-tiles) limits an entry to 65,535 bytes; staying well
// under that leaves room for future fields.
const MaxRecord = 60000

// MaxInline is the largest argument value, in bytes of JSON, that is written
// to the log as is. Anything larger is replaced by its digest.
const MaxInline = 1024

// MaxArgs is the largest set of arguments, in bytes of JSON, that is written
// to the log argument by argument. A larger set is replaced by one commitment
// to all of it. The limit depends on nothing but the arguments, so the same
// call is always logged the same way.
const MaxArgs = 16 << 10

// Decisions a record can carry.
const (
	Started       = "started"        // the broker process started
	PlanApproved  = "plan_approved"  // a person approved a plan; a task and its grant begin
	Delegated     = "delegated"      // a narrower grant was made for a sub-agent
	Denied        = "denied"         // an action was refused
	NeedsApproval = "needs_approval" // an action is waiting for a person
	Approved      = "approved"       // a person said yes; refers to the needs_approval record
	Declined      = "declined"       // a person said no; refers to the needs_approval record
	Allowed       = "allowed"        // an action passed every check and is about to run
	Executed      = "executed"       // the action ran; refers to the allowed record
	Failed        = "failed"         // the action was tried and failed; refers to the allowed record
	AccessEnded   = "access_ended"   // the task is over and its grant is revoked
	Note          = "note"           // something worth recording that authorizes nothing
)

// Actors.
const (
	Person  = "person"
	Planner = "planner"
	Reader  = "reader"
	System  = "system"
)

// Touch names one more thing an action reads or changes along the way.
// Attaching a file to an email is also a read of that file.
type Touch struct {
	Resource string `json:"resource"`
	Verb     string `json:"verb"`
}

// Entry is one activity record.
type Entry struct {
	Type     string                 `json:"type"`
	Time     string                 `json:"time"` // RFC 3339, UTC, from the box's clock
	Decision string                 `json:"decision"`
	Actor    string                 `json:"actor"`
	Who      string                 `json:"who,omitempty"`  // the signed-in person behind it, if any
	Task     string                 `json:"task,omitempty"` // the task it belongs to, if any
	Tool     string                 `json:"tool,omitempty"`
	Verb     string                 `json:"verb,omitempty"`
	Resource string                 `json:"resource,omitempty"`
	Effect   string                 `json:"effect,omitempty"`  // read, write or send
	Also     []Touch                `json:"also,omitempty"`    // what else the action touches; each needs its own grant
	Args     map[string]any         `json:"args,omitempty"`    // large values appear as digests
	Labels   map[string]label.Label `json:"labels,omitempty"`  // where each argument came from
	Payload  []string               `json:"payload,omitempty"` // arguments that carry content, not a destination
	Reason   string                 `json:"reason,omitempty"`  // plain words
	Ref      *uint64                `json:"ref,omitempty"`     // index of the record this one answers
	Detail   map[string]any         `json:"detail,omitempty"`  // facts specific to the decision
}

// TimeFormat is the layout of every timestamp in the log.
const TimeFormat = "2006-01-02T15:04:05.000000Z"

// Stamp formats t for a record.
func Stamp(t time.Time) string { return t.UTC().Format(TimeFormat) }

// Encode renders a record as the single line of JSON that goes into the log.
func Encode(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	out := bytes.TrimRight(buf.Bytes(), "\n")
	if len(out) > MaxRecord {
		return nil, fmt.Errorf("journal: record is %d bytes; the limit is %d", len(out), MaxRecord)
	}
	return out, nil
}

// maxDepth is how deep the arrays and objects of a record may be nested.
const maxDepth = 1000

// Unmarshal reads JSON that came from a log or a receipt. It accepts only
// what every careful reader reads the same way: valid UTF-8, no object with
// two members of one name, and nothing after the value. A member counts only
// under its exact name. Numbers in untyped values keep their text, as
// json.Number.
//
// Without this, a box could write a record that shows one thing to this
// software and another to somebody else's.
func Unmarshal(data []byte, into any) error {
	depth, quoted := 0, false
	for i := 0; i < len(data); i++ {
		switch c := data[i]; {
		case quoted && c == '\\':
			i++
		case c == '"':
			quoted = !quoted
		case quoted:
		case c == '[' || c == '{':
			if depth++; depth > maxDepth {
				return fmt.Errorf("it is nested more than %d deep", maxDepth)
			}
		case c == ']' || c == '}':
			depth--
		}
	}
	return jsonv2.Unmarshal(data, into, exactNumbers)
}

var exactNumbers = jsonv2.WithUnmarshalers(jsonv2.UnmarshalFromFunc(func(dec *jsontext.Decoder, v *any) error {
	if dec.PeekKind() != '0' {
		return errors.ErrUnsupported // the usual way
	}
	n, err := dec.ReadValue()
	*v = json.Number(n)
	return err
}))

// TypeOf returns the "type" field of a record without decoding the rest. It
// is empty if there is none or the record cannot be read.
func TypeOf(record []byte) string {
	var head struct {
		Type string `json:"type"`
	}
	if Unmarshal(record, &head) != nil {
		return ""
	}
	return head.Type
}

// Decode parses an activity record.
func Decode(record []byte) (Entry, error) {
	var e Entry
	if err := Unmarshal(record, &e); err != nil {
		return Entry{}, fmt.Errorf("journal: bad record: %w", err)
	}
	if e.Type != EntryType {
		return Entry{}, fmt.Errorf("journal: record type is %q, not %q", e.Type, EntryType)
	}
	return e, nil
}

// Digest returns "sha256:<hex>" for data.
func Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// LeafHash is the hash of a record as a leaf of the log's Merkle tree
// (RFC 6962: SHA-256 of a zero byte followed by the record).
func LeafHash(record []byte) [32]byte { return tlog.RecordHash(record) }

// Commitment returns the form in which the log refers to a value it does not
// copy: {"$digest": "sha256:...", "$bytes": n}. For a string the digest
// covers the string's bytes; for anything else it covers its JSON form.
//
// A digest keeps a value out of sight. It does not keep a short or guessable
// value secret from someone determined, who can hash guesses and compare.
func Commitment(v any) map[string]any {
	var raw []byte
	if s, ok := v.(string); ok {
		raw = []byte(s)
	} else {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(v); err != nil {
			raw = []byte(fmt.Sprint(v))
		} else {
			raw = bytes.TrimRight(buf.Bytes(), "\n")
		}
	}
	return map[string]any{"$digest": Digest(raw), "$bytes": len(raw)}
}

// Hidden reports whether a value with this label is kept out of the log:
// anything that came from content, and anything marked private. A sender's
// address is the one kind of untrusted value that is written as is, because
// who something was sent to is exactly what the log is for.
func Hidden(l label.Label) bool {
	return l.Sensitivity == label.Private || (l.IsUntrusted() && l.Kind != label.Sender)
}

// Loggable returns the form of a call's arguments that goes into the log.
//
// An argument is written as is only when it is small and is not content.
// It is replaced by a Commitment when any of these holds:
//
//   - the tool declared it as payload (a body, a subject, a file's text);
//   - its label says it came from content, or is private (see Hidden);
//   - its JSON form is larger than MaxInline.
//
// What stays readable is what an audit needs: recipients, addresses, paths,
// ids and flags that a person or a plan supplied. If even that comes to more
// than MaxArgs, the whole set is replaced by a single Commitment.
//
// A reader can rely on the shape: a logged value of the form
// {"$digest": ..., "$bytes": ...} is always a Commitment made here, never a
// value a caller supplied in that shape.
func Loggable(args map[string]any, labels map[string]label.Label, payload []string) map[string]any {
	if len(args) == 0 {
		return nil
	}
	out := make(map[string]any, len(args))
next:
	for k, v := range args {
		for _, p := range payload {
			if p == k {
				out[k] = Commitment(v)
				continue next
			}
		}
		if l, ok := labels[k]; ok && Hidden(l) {
			out[k] = Commitment(v)
			continue
		}
		// A value that happens to have the shape of a commitment is committed
		// to like any other, so that whatever looks like a commitment in the
		// log is one.
		if raw, err := Encode(v); err == nil && len(raw) <= MaxInline && !commitmentShaped(raw) {
			out[k] = v
			continue
		}
		out[k] = Commitment(v)
	}
	if raw, err := Encode(out); err != nil || len(raw) > MaxArgs || commitmentShaped(raw) {
		return Commitment(out)
	}
	return out
}

// commitmentShaped reports whether a value's JSON form would read back as a Commitment.
func commitmentShaped(raw []byte) bool {
	if len(raw) == 0 || raw[0] != '{' {
		return false
	}
	var m map[string]any
	return json.Unmarshal(raw, &m) == nil && IsCommitment(m)
}

// IsCommitment reports whether a logged value is a Commitment rather than
// the value itself.
func IsCommitment(v any) bool {
	m, ok := v.(map[string]any)
	if !ok || len(m) != 2 {
		return false
	}
	switch m["$bytes"].(type) {
	case json.Number, float64, int, int64:
	default:
		return false
	}
	d, _ := m["$digest"].(string)
	d, ok = strings.CutPrefix(d, "sha256:")
	return ok && len(d) == 64 && strings.Trim(d, "0123456789abcdef") == ""
}

// Log is the write side of an activity log. Append must not return until the
// record is durably stored, because the broker relies on the record of an
// action being written before the action runs.
type Log interface {
	// Append adds one record and returns its index in the log.
	Append(ctx context.Context, record []byte) (uint64, error)
}

// Memory is an in-memory Log for tests and examples. It is not tamper-evident
// and keeps nothing after the process exits.
type Memory struct {
	mu      sync.Mutex
	records [][]byte
	// Fail, when set, makes every Append fail with it. Tests use this to check
	// that nothing runs when the log cannot be written.
	Fail error
}

// Append implements Log.
func (m *Memory) Append(_ context.Context, record []byte) (uint64, error) {
	if len(record) == 0 || len(record) > MaxRecord {
		return 0, errors.New("journal: record is empty or too large")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Fail != nil {
		return 0, m.Fail
	}
	m.records = append(m.records, append([]byte(nil), record...))
	return uint64(len(m.records) - 1), nil
}

// Records returns a copy of everything appended so far.
func (m *Memory) Records() [][]byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([][]byte(nil), m.records...)
}

// Entries decodes every activity record, skipping records of other types.
func (m *Memory) Entries() []Entry {
	var out []Entry
	for _, r := range m.Records() {
		if e, err := Decode(r); err == nil {
			out = append(out, e)
		}
	}
	return out
}
