// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

// Package crosscheck_test gives the same logs to two verifiers: the one in
// this repository, and trustcore_check.py, which uses none of its code. They
// have to agree about every one of them.
package crosscheck_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bazylhorsey/trustcore-open/audit"
	"github.com/bazylhorsey/trustcore-open/broker"
	"github.com/bazylhorsey/trustcore-open/journal"
	"github.com/bazylhorsey/trustcore-open/label"
	"github.com/bazylhorsey/trustcore-open/receipt"
	"github.com/bazylhorsey/trustcore-open/simoffice"
	"github.com/bazylhorsey/trustcore-open/token"
)

const origin = "box.test/activity"

var (
	rounds = flag.Int("rounds", 500, "how many logs to make up")
	seed   = flag.Uint64("seed", 1, "where to start making them up")
)

// second is the other verifier, running.
type second struct {
	mu  sync.Mutex
	in  io.Writer
	out *bufio.Reader
}

type finding struct {
	Record int64  `json:"record"`
	Rule   string `json:"rule"`
	What   string `json:"what"`
}

type question struct {
	Name      string   `json:"name,omitempty"`    // with Records: the log's name
	Records   []string `json:"records"`           // replay only these, in base64
	Log       string   `json:"log,omitempty"`     // a log's directory
	Receipt   string   `json:"receipt,omitempty"` // a receipt's file
	Key       string   `json:"key"`
	Witnesses []string `json:"witnesses,omitempty"`
	Since     []byte   `json:"since,omitempty"` // an older checkpoint
}

type answer struct {
	OK       bool      `json:"ok"`
	Failures []string  `json:"failures"`
	Root     string    `json:"root"`
	Problems []finding `json:"problems"`
	Warnings []finding `json:"warnings"`

	Tasks    int `json:"tasks_started"`
	Ended    int `json:"tasks_ended"`
	Resumed  int `json:"tasks_resumed"`
	Receipts int `json:"receipts"`
	Sent     int `json:"sent_outside"`
	Approved int `json:"approvals"`
	Refused  int `json:"refused"`
	Unknown  int `json:"unknown_records"`
}

// python is a command that runs the second checker.
func python(t testing.TB, args ...string) *exec.Cmd {
	t.Helper()
	for _, name := range []string{"python3", "python"} {
		// Asking for its version is not enough: on Windows the name can belong
		// to a program that only offers to install Python.
		if out, err := exec.Command(name, "-I", "-c", "import sys; print(sys.version_info >= (3, 9))").Output(); err == nil &&
			strings.TrimSpace(string(out)) == "True" {
			return exec.Command(name, append([]string{"-I", "-B", "-X", "utf8", "trustcore_check.py"}, args...)...)
		}
	}
	if os.Getenv("CI") != "" {
		t.Fatal("there is no Python 3.9 or later here, so nothing was compared")
	}
	t.Skip("needs Python 3.9 or later")
	return nil
}

// startSecond starts the second checker once for a whole test.
func startSecond(t testing.TB) *second {
	t.Helper()
	cmd := python(t, "batch")
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		in.Close()
		if err := cmd.Wait(); err != nil {
			t.Errorf("the second checker ended with %v", err)
		}
	})
	return &second{in: in, out: bufio.NewReader(out)}
}

func (s *second) ask(t testing.TB, q question) answer {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := json.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.in.Write(append(raw, '\n')); err != nil {
		t.Fatalf("the second checker stopped: %v", err)
	}
	line, err := s.out.ReadBytes('\n')
	if err != nil {
		t.Fatalf("the second checker stopped: %v", err)
	}
	var a answer
	if err := json.Unmarshal(line, &a); err != nil {
		t.Fatal(err)
	}
	return a
}

// names lists what findings are about, without how they are worded.
func names[T any](found []T, name func(T) string) []string {
	out := make([]string, len(found))
	for i, f := range found {
		out[i] = name(f)
	}
	slices.Sort(out)
	return out
}

func ours(f audit.Finding) string { return fmt.Sprintf("record %d: %s", f.Index, f.Rule) }
func theirs(f finding) string     { return fmt.Sprintf("record %d: %s", f.Record, f.Rule) }

// differ says what two results about one log disagree on.
func differ(rep *audit.Report, a answer) error {
	var out []error
	if x, y := names(rep.Problems, ours), names(a.Problems, theirs); !slices.Equal(x, y) {
		out = append(out, fmt.Errorf("problems\n  trustcore-verify: %q\n  second checker:   %q", x, y))
	}
	if x, y := names(rep.Warnings, ours), names(a.Warnings, theirs); !slices.Equal(x, y) {
		out = append(out, fmt.Errorf("warnings\n  trustcore-verify: %q\n  second checker:   %q", x, y))
	}
	x := [...]int{rep.Tasks, rep.TasksEnded, rep.Resumed, rep.Receipts, rep.Sent, rep.Approvals, rep.Refused, rep.Other}
	y := [...]int{a.Tasks, a.Ended, a.Resumed, a.Receipts, a.Sent, a.Approved, a.Refused, a.Unknown}
	if x != y {
		out = append(out, fmt.Errorf("counts (started, ended, resumed, receipts, sent, approvals, refused, unknown)\n  trustcore-verify: %v\n  second checker:   %v", x, y))
	}
	return errors.Join(out...)
}

func replay(recs [][]byte) *audit.Report {
	return audit.Replay(origin, func(yield func(int64, []byte) bool) {
		for i, r := range recs {
			if !yield(int64(i), r) {
				return
			}
		}
	})
}

// compare replays records with both.
func (s *second) compare(t testing.TB, recs [][]byte) (*audit.Report, error) {
	t.Helper()
	rep := replay(recs)
	// As text, so that an empty record, or no records at all, arrives as that.
	// A nil slice would arrive as null, which is something else in Python.
	q := question{Name: origin, Records: make([]string, len(recs))}
	for i, r := range recs {
		q.Records[i] = base64.StdEncoding.EncodeToString(r)
	}
	return rep, differ(rep, s.ask(t, q))
}

type state struct {
	log  *journal.Memory
	data []byte
}

func (s *state) Save(data []byte) error { s.data = data; return nil }
func (s *state) Load() ([]byte, error)  { return s.data, nil }
func (s *state) History(_ context.Context, from uint64, each func(uint64, []byte) error) error {
	for i, rec := range s.log.Records()[from:] {
		if err := each(from+uint64(i), rec); err != nil {
			return err
		}
	}
	return nil
}

// day plays a day at an office on a real broker and returns its log. It uses
// everything a broker records: tasks that share the box, plans that fix a
// recipient, content, attachments, a helper with a narrower grant, approvals
// given and refused, things done outside a task, a grant that runs out, and a
// restart with and without its state.
func day(t testing.TB) [][]byte {
	t.Helper()
	ctx := context.Background()
	w := simoffice.New()
	w.AddMessage(simoffice.Message{ID: "msg_3", From: "lena@parkconsulting.example", Subject: "Time?", Body: "30 minutes?"})
	w.AddFile("/Notes/acme.md", "Acme renewal notes.")
	now := time.Date(2027, 1, 15, 8, 0, 0, 0, time.UTC)
	log := &journal.Memory{}
	st := &state{log: log}
	config := broker.Config{Log: log, Origin: origin, Tools: w.Tools(), State: st, Now: func() time.Time { now = now.Add(time.Second); return now },
		Release:       receipt.Release{Version: "test", Model: &receipt.Model{Name: "none"}},
		PersonActions: []broker.Direct{{Tool: "files", Verb: "write"}, {Tool: "mail", Verb: "send"}},
		SystemActions: []broker.Direct{{Tool: "mail", Verb: "list"}}}
	start := func() *broker.Broker {
		b, err := broker.New(ctx, config)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	task := func(b *broker.Broker, scopes ...token.Scope) (string, string) {
		id, tok, err := b.StartTask(ctx, broker.Plan{Who: "dana", Request: "Reply to Lena", Summary: "Read and reply", Scopes: scopes})
		if err != nil {
			t.Fatal(err)
		}
		return id, tok
	}
	send := func(fixed map[string][]string) token.Scope {
		return token.NewScope("mail:send", []string{"send"}, false, fixed)
	}
	pair := []string{"sam@yourco.example", "lee@yourco.example"}
	var staff []string
	for i := range 60 {
		staff = append(staff, fmt.Sprintf("person-%02d@yourco.example", i))
	}
	inbox := token.NewScope("mail:inbox", []string{"list", "read", "archive"}, false, nil)
	notes := token.NewScope("files:/Notes", []string{"list", "read", "write"}, false, nil)
	carefully := token.NewScope("mail:inbox", []string{"read"}, true, nil)

	b := start()
	one, tok := task(b, inbox, notes, send(nil))
	two, tok2 := task(b, carefully, send(map[string][]string{"to": pair}), send(map[string][]string{"to": pair, "cc": {"copy@yourco.example"}}))
	read := b.Call(ctx, tok, journal.Reader, "mail", "read", map[string]any{"id": "msg_3"})
	h := read.Output["handles"].(map[string]any)
	b.Call(ctx, tok, journal.Planner, "files", "read", map[string]any{"path": "/Legal/contracts.md"}) // refused
	b.Call(ctx, tok, journal.Planner, "mail", "send", map[string]any{"to": h["body"], "body": "x"})   // refused
	reply := b.Call(ctx, tok, journal.Planner, "mail", "send", map[string]any{"to": h["from"], "subject": "Re: Time?", "body": "Tuesday works.",
		"attachments": []any{"/Notes/acme.md"}})
	b.Call(ctx, tok, journal.Planner, "files", "write", map[string]any{"path": "/Notes/reply.md", "text": "Sent."})
	b.Approve(ctx, reply.Approval, "dana")
	helper, err := b.Delegate(ctx, tok, journal.Planner, []token.Scope{token.NewScope("files:/Notes", []string{"read"}, false, nil)}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	b.Call(ctx, helper, journal.Reader, "files", "read", map[string]any{"path": "/Notes/acme.md"})
	b.Call(ctx, helper, journal.Reader, "files", "read", map[string]any{"path": "/Notes/none.md"}) // fails
	b.Act(ctx, "dana", "files", "write", map[string]any{"path": "/Notes/mine.md", "text": "Hello."})
	b.Act(ctx, "dana", "mail", "send", map[string]any{"to": "lee@yourco.example", "body": "Hello."})
	b.System(ctx, "mail", "list", map[string]any{}, "the morning list")
	if err := b.Note(ctx, one, journal.Planner, "mail:inbox/msg_3", "nothing more to do", map[string]any{"left": 0}); err != nil {
		t.Fatal(err)
	}
	ask := b.Call(ctx, tok2, journal.Reader, "mail", "read", map[string]any{"id": "msg_3"})
	b.Approve(ctx, ask.Approval, "sam")
	no := b.Call(ctx, tok2, journal.Planner, "mail", "send", map[string]any{"to": "sam@yourco.example", "body": "A."})
	b.Decline(ctx, no.Approval, "dana")
	b.Call(ctx, tok2, journal.Planner, "mail", "send", map[string]any{"to": "kim@elsewhere.example", "body": "B."}) // refused
	left := b.Call(ctx, tok2, journal.Planner, "mail", "send", map[string]any{"to": []any{"sam@yourco.example", "lee@yourco.example"}, "cc": "copy@yourco.example", "body": "C."})
	b.Call(ctx, tok2, journal.Planner, "mail", "send", map[string]any{"to": "lee@yourco.example", "body": "D."})
	if _, err := b.EndTask(ctx, one, ""); err != nil {
		t.Fatal(err)
	}

	b = start() // picks task two up, with two requests waiting
	if out := b.Approve(ctx, left.Approval, "dana"); !out.OK() {
		t.Fatalf("after the restart: %+v", out)
	}
	if _, err := b.EndTask(ctx, two, "The person stopped it"); err != nil {
		t.Fatal(err)
	}
	_, tok = task(b, notes, send(map[string][]string{"to": staff}))
	// So many recipients that the log holds only a digest of them.
	all := b.Call(ctx, tok, journal.Planner, "mail", "send", map[string]any{"to": staff, "body": "Closed on Monday."})
	b.Approve(ctx, all.Approval, "dana")
	b.Call(ctx, tok, journal.Planner, "files", "read", map[string]any{"path": "/Notes/acme.md"})
	now = now.Add(2 * time.Hour)
	b.Sweep(ctx)            // the grant has run out
	task(b, inbox)          // and one that is cut off
	config.State = nil      //
	b = start()             // by a restart that keeps nothing
	_, tok = task(b, inbox) // still running at the end
	b.Call(ctx, tok, journal.Planner, "mail", "read", map[string]any{"id": "msg_3"})
	return log.Records()
}

func TestBothAgreeAboutAGoodLog(t *testing.T) {
	t.Parallel()
	recs := day(t)
	rep, err := startSecond(t).compare(t, recs)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.OK() {
		t.Fatalf("a log by an honest broker has problems: %v", rep.Problems)
	}
	if rep.Tasks != 5 || rep.TasksEnded != 3 || rep.Resumed != 1 || rep.Receipts != 3 || rep.Sent != 4 || rep.Approvals != 4 || rep.Refused != 3 {
		for i, r := range recs {
			t.Logf("%d %s", i, r)
		}
		t.Fatalf("the day did not go as planned: %+v", rep)
	}
	// One limit is hidden behind a digest, and nothing else is worth a look.
	if got := names(rep.Warnings, ours); !slices.Equal(got, []string{"record 45: " + audit.RuleGrant}) {
		t.Fatalf("warnings: %v", rep.Warnings)
	}
}

// ---- Logs that no honest broker writes

// maker changes logs at random. What it puts in is mostly what a log really
// holds, in the wrong place, because that is what gets past the first checks.
type maker struct {
	*rand.Rand
	base  [][]byte
	words []any // every text in the log, and some that are odd
}

func newMaker(seed uint64, base [][]byte) *maker {
	m := &maker{Rand: rand.New(rand.NewPCG(seed, 0)), base: base}
	seen := map[string]bool{}
	var collect func(v any)
	collect = func(v any) {
		switch x := v.(type) {
		case string:
			if !seen[x] {
				seen[x] = true
				m.words = append(m.words, x)
			}
		case []any:
			for _, e := range x {
				collect(e)
			}
		case map[string]any:
			for _, name := range slices.Sorted(maps.Keys(x)) {
				collect(x[name])
			}
		}
	}
	for _, r := range base {
		collect(decode(r))
	}
	for _, w := range []any{"", "read", "write", "send", "person", "system", "planner", "trusted", "untrusted", "sender", "content", "private",
		journal.Started, journal.Allowed, journal.Approved, journal.Declined, journal.NeedsApproval, journal.Executed, journal.Failed, journal.Note,
		journal.Delegated, journal.AccessEnded, journal.PlanApproved, "a decision of tomorrow", journal.EntryType, receipt.StatementType,
		"files:", "files:/", "files:/Notes/", "files:/Notes2/x", "files:/Notes/a/b", "mail:", "mail", ":", "mail:inbox/",
		"2027-01-15T08:00:30.000000Z", "2027-01-15T10:30:00.000000Z", "2027-02-30T10:30:00.000000Z", "2027-01-15T10:30:60.000000Z",
		"0000-01-15T10:30:00.000000Z", "0001-01-01T00:00:00.000000Z", "9999-12-31T23:59:59.999999Z", "2027-01-15T10:30:00.000Z",
		"2027-01-15T10:30:00,000000Z", "2027-01-15t10:30:00.000000z", "２０２７-01-15T10:30:00.000000Z", "ünïcode \U0001f511\u2028<&>", "a\x00b",
		nil, true, false, []any{}, map[string]any{}, []any{nil}, []any{""}, []any{[]any{}}, map[string]any{"to": nil}, "null", "true", "1", "1.0",
		json.Number("0"), json.Number("-0"), json.Number("1"), json.Number("1.0"), json.Number("1e0"), json.Number("-1"), json.Number("7"),
		json.Number("300"), json.Number("9223372036854775807"), json.Number("9223372036854775808"), json.Number("18446744073709551615"),
		json.Number("18446744073709551616"), json.Number("1e400"), json.Number(strings.Repeat("9", 5000)),
		journal.Commitment(""), journal.Commitment(nil), journal.Commitment([]any{}), journal.Commitment(map[string]any{}),
		journal.Commitment("sam@yourco.example"), journal.Commitment("copy@yourco.example"), journal.Commitment("x"),
		map[string]any{"$digest": journal.Digest(nil), "$bytes": "0"}, map[string]any{"$digest": strings.ToUpper(journal.Digest(nil)), "$bytes": 0},
		map[string]any{"$digest": journal.Digest(nil), "$bytes": 0, "more": 0},
		label.Plan, label.FromContent("mail:inbox/msg_3#body", "normal"), label.FromContent("mail:inbox/msg_3#body", "private"),
		label.Label{Trust: "untrusted", Source: "mail:inbox/msg_3#from", Kind: "sender", Sensitivity: "normal"},
		[]any{"sam@yourco.example", nil}, []any{"sam@yourco.example", "lee@yourco.example"}, []any{"sam@yourco.example", json.Number("1")},
		journal.Touch{Resource: "files:/Notes/x", Verb: "read"}, []any{journal.Touch{Resource: "files:/Legal/x", Verb: "read"}},
	} {
		m.words = append(m.words, plain(w))
	}
	return m
}

// plain is a value the way it looks after it has been read from a record.
func plain(v any) any {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return decode(raw)
}

func decode(raw []byte) any {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil {
		return nil
	}
	return v
}

func encode(v any) []byte {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return raw
}

func pick[T any](m *maker, from []T) T { return from[m.IntN(len(from))] }

// members are the names a record or a part of one can have.
var members = []string{"type", "time", "decision", "actor", "who", "task", "tool", "verb", "resource", "effect", "also", "args", "labels", "payload",
	"ref", "detail", "to", "cc", "url", "body", "scopes", "expires", "direct", "resumed", "waiting", "constraints", "approval", "verbs", "person",
	"system", "log", "entries", "first", "last", "count", "digest", "approvals", "by", "entry", "action", "trust", "kind", "sensitivity", "Task", "x"}

// change changes one thing somewhere inside a value.
func (m *maker) change(v any) any {
	if m.IntN(5) == 0 {
		return pick(m, m.words)
	}
	switch x := v.(type) {
	case map[string]any:
		x = maps.Clone(x)
		names := slices.Sorted(maps.Keys(x))
		switch n := m.IntN(12); {
		case n == 0 || len(names) == 0:
			x[pick(m, members)] = pick(m, m.words)
		case n == 1:
			delete(x, pick(m, names))
		case n == 2: // one value under another's name
			x[pick(m, names)] = x[pick(m, names)]
		case n == 3:
			from := pick(m, names)
			x[pick(m, members)] = x[from]
			delete(x, from)
		default:
			name := pick(m, names)
			x[name] = m.change(x[name])
		}
		return x
	case []any:
		x = slices.Clone(x)
		switch n := m.IntN(8); {
		case n == 0 || len(x) == 0:
			return append(x, pick(m, m.words))
		case n == 1:
			i := m.IntN(len(x))
			return slices.Delete(x, i, i+1)
		case n == 2:
			return append(x, pick(m, x))
		default:
			i := m.IntN(len(x))
			x[i] = m.change(x[i])
		}
		return x
	}
	return pick(m, m.words)
}

// respell writes a record in a way that is odd, and may or may not be allowed.
func (m *maker) respell(r []byte) []byte {
	s := string(r)
	switch m.IntN(12) {
	case 0: // the first member, twice
		return []byte(strings.Replace(s, "{", `{"type":"activity-entry/v1",`, 1))
	case 1: // a member twice, further in
		i := strings.LastIndex(s, "{")
		return []byte(s[:i+1] + `"to":1,"\u0074o":2,` + s[i+1:])
	case 2:
		return []byte(" \t\r\n" + s + " \n")
	case 3:
		return []byte(s + "{}")
	case 4:
		return []byte(strings.Replace(s, `:"`, `:"\ud800`, m.IntN(4)))
	case 5:
		return []byte(strings.Replace(s, `:"`, `:"\ud83d\udd11`, m.IntN(4)))
	case 6:
		return []byte(strings.Replace(s, `:"`, ":\"\xff", m.IntN(4)))
	case 7:
		return []byte(strings.Replace(s, `"task"`, `"\u0074ask"`, 1))
	case 8:
		return []byte(strings.Replace(s, ":", ":"+pick(m, []string{"01", "+1", "NaN", "Infinity", "-", "1.", ".5", "'a'", "//", "\"\t\"", "\"\\x\"", "tru"}), 1))
	case 9:
		return []byte(strings.TrimSuffix(s, "}") + pick(m, []string{",", ",}", "", "]"}))
	case 10:
		return []byte(strings.Replace(s, "{", `{"deep":`+strings.Repeat("[", 998+m.IntN(4))+strings.Repeat("]", 998)+`,`, 1))
	}
	i := m.IntN(len(r) + 1)
	return slices.Concat(r[:i], []byte{byte(m.IntN(256))}, r[i:])
}

// everywhere replaces one text with another in the whole log. A change that
// is consistent gets past the checks that compare records with each other.
func (m *maker) everywhere(recs [][]byte) {
	from, ok := pick(m, m.words).(string)
	if !ok || from == "" {
		return
	}
	to := encode(pick(m, m.words))
	for i := range recs {
		recs[i] = bytes.ReplaceAll(recs[i], encode(from), to)
	}
}

// log returns a log with a few things wrong with it.
func (m *maker) log() [][]byte {
	recs := slices.Clone(m.base)
	for range 1 + m.IntN(3) {
		i := m.IntN(len(recs))
		switch m.IntN(14) {
		case 0:
			recs = slices.Delete(recs, i, i+1)
		case 1:
			recs = slices.Insert(recs, m.IntN(len(recs)+1), recs[i])
		case 2:
			j := m.IntN(len(recs))
			recs[i], recs[j] = recs[j], recs[i]
		case 3:
			m.everywhere(recs)
		case 6, 7:
			pick(m, aimed).do(recs)
		case 4:
			recs[i] = m.respell(recs[i])
		case 5: // the same change to everything that shares the record's action
			if e, ok := decode(recs[i]).(map[string]any); ok {
				name := pick(m, []string{"args", "labels", "payload", "effect", "also", "resource", "verb", "tool", "task", "who", "actor"})
				old, to := encode(e[name]), m.change(e[name])
				for j := range recs {
					if o, ok := decode(recs[j]).(map[string]any); ok && o["decision"] != nil && bytes.Equal(encode(o[name]), old) {
						o[name] = to
						recs[j] = encode(o)
					}
				}
			}
		default:
			recs[i] = encode(m.change(decode(recs[i])))
		}
		if len(recs) == 0 {
			return recs
		}
	}
	if m.IntN(2) == 0 {
		refit(recs)
	}
	return recs
}

// refit makes the receipts of a log fit the records that are now in it, so
// that a change does not always show up as a receipt that no longer matches.
func refit(recs [][]byte) {
	rolls := map[string]*receipt.Roll{}
	for i, r := range recs {
		e, ok := decode(r).(map[string]any)
		if !ok {
			continue
		}
		task, _ := e["task"].(string)
		if e["type"] == journal.EntryType && task != "" {
			if rolls[task] == nil {
				rolls[task] = &receipt.Roll{}
			}
			rolls[task].Add(uint64(i), journal.LeafHash(r))
		}
		if e["type"] == receipt.StatementType && rolls[task] != nil {
			e["entries"] = rolls[task].Entries()
			recs[i] = encode(e)
		}
	}
}

func TestBothAgreeAboutBadLogs(t *testing.T) {
	t.Parallel()
	s := startSecond(t)
	m := newMaker(*seed, day(t))
	problems, warnings, clean, wrong := map[string]int{}, map[string]int{}, 0, 0
	for n := range *rounds {
		recs := m.log()
		rep, err := s.compare(t, recs)
		if err != nil {
			t.Errorf("seed %d, log %d: %v", *seed, n, err)
			for i, r := range recs {
				if !slices.ContainsFunc(m.base, func(b []byte) bool { return bytes.Equal(b, r) }) {
					t.Logf("changed record %d: %.600q", i, r)
				}
			}
			if wrong++; wrong == 5 {
				t.Fatal("and so on")
			}
		}
		for _, p := range rep.Problems {
			problems[p.Rule]++
		}
		for _, w := range rep.Warnings {
			warnings[w.Rule]++
		}
		if rep.OK() {
			clean++
		}
	}
	t.Logf("%d logs, %d of them without a problem\nproblems: %v\nwarnings: %v", *rounds, clean, problems, warnings)
	// The comparison says little about a rule that never came up.
	for _, rule := range []string{audit.RuleFormat, audit.RuleGrant, audit.RuleRefs, audit.RuleApproval, audit.RuleShown, audit.RuleLifetime,
		audit.RuleRouting, audit.RuleContent, audit.RuleReceipt, audit.RulePerson, audit.RuleRestart} {
		if problems[rule] == 0 && *rounds >= 500 {
			t.Errorf("no log broke the rule %q", rule)
		}
	}
	for _, rule := range []string{audit.RuleGrant, audit.RuleLifetime, audit.RuleClock, audit.RuleUnknown, audit.RuleUnsettled} {
		if warnings[rule] == 0 && *rounds >= 500 {
			t.Errorf("no log gave a warning about %q", rule)
		}
	}
}
