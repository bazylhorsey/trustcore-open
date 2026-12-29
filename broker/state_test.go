// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

package broker_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bazylhorsey/trustcore-open/audit"
	"github.com/bazylhorsey/trustcore-open/broker"
	"github.com/bazylhorsey/trustcore-open/journal"
	"github.com/bazylhorsey/trustcore-open/policy"
	"github.com/bazylhorsey/trustcore-open/receipt"
	"github.com/bazylhorsey/trustcore-open/token"
)

// memoryState keeps what a broker saves, and hands it the log back.
type memoryState struct {
	log  *journal.Memory
	data []byte
	fail error
}

func (s *memoryState) Save(data []byte) error { s.data = append([]byte(nil), data...); return nil }
func (s *memoryState) Load() ([]byte, error)  { return s.data, s.fail }
func (s *memoryState) History(_ context.Context, from uint64, each func(uint64, []byte) error) error {
	for i, rec := range s.log.Records() {
		if uint64(i) >= from {
			if err := each(uint64(i), rec); err != nil {
				return err
			}
		}
	}
	return nil
}

// restart puts a new broker in place of the fixture's, as if the machine had
// been switched off and on. The old one is not told.
func (f *fixture) restart(st *memoryState) {
	f.t.Helper()
	b, err := broker.New(f.ctx, broker.Config{Log: f.log, Origin: "box.example-office.test/activity", Tools: f.world.Tools(), Now: f.clock.Now, State: st})
	if err != nil {
		f.t.Fatal(err)
	}
	f.b = b
}

func resumable(t *testing.T) (*fixture, *memoryState) {
	f := setup(t)
	st := &memoryState{log: f.log}
	f.restart(st)
	return f, st
}

func (f *fixture) replay() *audit.Report {
	return audit.Replay("box.example-office.test/activity", func(yield func(int64, []byte) bool) {
		for i, rec := range f.log.Records() {
			if !yield(int64(i), rec) {
				return
			}
		}
	})
}

func (f *fixture) lastStart() journal.Entry {
	entries := f.log.Entries()
	for i := len(entries) - 1; ; i-- {
		if entries[i].Decision == journal.Started {
			return entries[i]
		}
	}
}

var everyday = []token.Scope{scope("mail:inbox", "list", "read"), scope("mail:send", "send"), scope("files:/Notes", "read", "write")}

func TestATaskSurvivesARestart(t *testing.T) {
	f, st := resumable(t)
	id, old := f.start("dana", everyday...)
	wantStatus(t, f.b.Call(f.ctx, old, journal.Planner, "files", "read", map[string]any{"path": "/Notes/acme.md"}), broker.Executed, "")
	mail := map[string]any{"to": "lena@parkconsulting.example", "subject": "Tuesday", "body": "Tuesday at 10 works."}
	first := f.b.Call(f.ctx, old, journal.Planner, "mail", "send", mail)
	second := f.b.Call(f.ctx, old, journal.Planner, "mail", "send", mail)
	wantStatus(t, f.b.Approve(f.ctx, first.Approval, "dana"), broker.Executed, "")

	f.clock.Advance(10 * time.Minute)
	f.restart(st)
	got := f.b.Resumed()
	if len(got) != 1 || got[0].Task != id || got[0].Who != "dana" || got[0].Request != "Sort my inbox" || len(got[0].Scopes) != 3 {
		t.Fatalf("%+v", got)
	}
	// The old token is void. The new one does what the plan said and no more.
	wantStatus(t, f.b.Call(f.ctx, old, journal.Planner, "mail", "list", nil), broker.Denied, "")
	tok := got[0].Token
	wantStatus(t, f.b.Call(f.ctx, tok, journal.Planner, "mail", "list", nil), broker.Executed, "")
	wantStatus(t, f.b.Call(f.ctx, tok, journal.Planner, "files", "read", map[string]any{"path": "/Legal/contracts.md"}), broker.Denied, "no grant")

	// What was waiting still is, exactly as it was. What was answered is not.
	waiting := f.b.Pending(id)
	if len(waiting) != 1 || waiting[0].ID != second.Approval || waiting[0].Entry != second.Entry {
		t.Fatalf("%+v", waiting)
	}
	wantStatus(t, f.b.Approve(f.ctx, first.Approval, "dana"), broker.Denied, "no pending approval")
	wantStatus(t, f.b.Approve(f.ctx, second.Approval, "sam"), broker.Executed, "")
	if n := len(f.world.Outbox()); n != 2 {
		t.Fatalf("%d messages were sent", n)
	}

	// A second restart, then the end. One receipt covers all of it.
	f.restart(st)
	if len(f.b.Resumed()) != 1 {
		t.Fatal("the second restart ended the task")
	}
	index, err := f.b.EndTask(f.ctx, id, "")
	if err != nil {
		t.Fatal(err)
	}
	var rc receipt.Statement
	if err := json.Unmarshal(f.log.Records()[index], &rc); err != nil {
		t.Fatal(err)
	}
	if len(rc.Approvals) != 2 || len(rc.Sources) != 1 || rc.Sources[0].Ref != "files:/Notes/acme.md" {
		t.Fatalf("%+v", rc)
	}
	rep := f.replay()
	if !rep.OK() || rep.Resumed != 2 || len(rep.Warnings) != 0 {
		t.Fatalf("resumed %d\nproblems %v\nwarnings %v", rep.Resumed, rep.Problems, rep.Warnings)
	}
	f.restart(st)
	if n := len(f.b.Resumed()); n != 0 {
		t.Fatalf("%d tasks came back after they had ended", n)
	}
}

func TestWithoutAStateARestartEndsEverything(t *testing.T) {
	f, st := resumable(t)
	id, tok := f.start("dana", everyday...)
	f.b, _ = broker.New(f.ctx, broker.Config{Log: f.log, Tools: f.world.Tools(), Now: f.clock.Now})
	wantStatus(t, f.b.Call(f.ctx, tok, journal.Planner, "mail", "list", nil), broker.Denied, "")

	// Turning it on afterwards does not bring back what that restart ended.
	f.restart(st)
	if got := f.b.Resumed(); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
	if _, err := f.b.EndTask(f.ctx, id, ""); err == nil {
		t.Fatal("the task is running")
	}
	if rep := f.replay(); !rep.OK() {
		t.Fatal(rep.Problems)
	}
}

// Whatever is saved, the log decides.
func TestAnOldStateBringsNothingBack(t *testing.T) {
	f, st := resumable(t)
	id, tok := f.start("dana", everyday...)
	p := f.b.Call(f.ctx, tok, journal.Planner, "mail", "send", map[string]any{"to": "lena@parkconsulting.example", "subject": "Hi", "body": "Hello."})
	waiting := st.data

	// The request was declined, and an older state says it is still waiting.
	f.b.Decline(f.ctx, p.Approval, "dana")
	st.data = waiting
	f.restart(st)
	if got := f.b.Pending(id); len(f.b.Resumed()) != 1 || len(got) != 0 {
		t.Fatalf("a declined request came back: %+v", got)
	}

	// The task ended, and an older state says it is still running.
	running := st.data
	if _, err := f.b.EndTask(f.ctx, id, ""); err != nil {
		t.Fatal(err)
	}
	st.data = running
	f.restart(st)
	if got := f.b.Resumed(); len(got) != 0 {
		t.Fatalf("a task that ended came back: %+v", got)
	}
	if rep := f.replay(); !rep.OK() {
		t.Fatal(rep.Problems)
	}
}

func TestAStateThatDisagreesWithTheLogIsNotUsed(t *testing.T) {
	change := func(t *testing.T, old, new string) (*fixture, *memoryState) {
		f, st := resumable(t)
		_, tok := f.start("dana", everyday...)
		f.b.Call(f.ctx, tok, journal.Planner, "mail", "send", map[string]any{"to": "lena@parkconsulting.example", "subject": "Hi", "body": "Hello."})
		changed := strings.ReplaceAll(string(st.data), old, new)
		if changed == string(st.data) {
			t.Fatalf("%q is not in the state: %s", old, st.data)
		}
		st.data = []byte(changed)
		f.restart(st)
		return f, st
	}
	// What was waiting has to be, to the letter, what the log recorded.
	for old, new := range map[string]string{
		"lena@parkconsulting.example": "eve@elsewhere.example",
		"Hello.":                      "Goodbye.",
		`"trust":"trusted"`:           `"trust":"untrusted"`,
	} {
		f, _ := change(t, old, new)
		if got := f.b.Pending(""); len(f.b.Resumed()) != 1 || len(got) != 0 {
			t.Errorf("%q for %q: %+v", new, old, got)
		}
	}
	// The plan is the one the log has, or none.
	if f, _ := change(t, `"plan_hash":"`, `"plan_hash":"00`); len(f.b.Resumed()) != 0 {
		t.Error("a plan the log does not hold was resumed")
	}
	if f, _ := change(t, `"plan":2`, `"plan":1`); len(f.b.Resumed()) != 0 {
		t.Error("a plan at another record was resumed")
	}
	// A state that cannot be read ends everything, and the log says so.
	f, _ := change(t, `"type":"broker-state/v1"`, `"type":"broker-state/v9"`)
	if e := f.lastStart(); len(f.b.Resumed()) != 0 || e.Detail["not_resumed"] == nil {
		t.Errorf("%+v", e)
	}
}

// press is a tool whose description of the same call can change, as when a
// file it is about to print has grown.
type press struct{ pages *string }

func (press) Name() string { return "press" }
func (p press) Describe(string, map[string]any) (broker.Action, error) {
	return broker.Action{Resource: "press:/queue", Effect: policy.Send,
		Preview: broker.Preview{Title: "Print a leaflet", Fields: []broker.Field{{Label: "Pages", Value: *p.pages}}}}, nil
}
func (press) Execute(context.Context, string, map[string]any) (broker.Result, error) {
	return broker.Result{}, nil
}

func TestAToolThatChangedCancelsWhatWasWaiting(t *testing.T) {
	pages, log, ctx := "2", &journal.Memory{}, context.Background()
	st := &memoryState{log: log}
	start := func() *broker.Broker {
		b, err := broker.New(ctx, broker.Config{Log: log, Tools: []broker.Tool{press{&pages}}, State: st})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	b := start()
	_, tok, err := b.StartTask(ctx, broker.Plan{Who: "dana", Scopes: []token.Scope{scope("press:/queue", "print")}})
	if err != nil {
		t.Fatal(err)
	}
	b.Call(ctx, tok, journal.Planner, "press", "print", nil)
	if b = start(); len(b.Pending("")) != 1 {
		t.Fatal("nothing changed, but the request is gone")
	}
	pages = "200"
	if b = start(); len(b.Resumed()) != 1 || len(b.Pending("")) != 0 {
		t.Fatalf("the person would approve something other than they are shown: %+v", b.Pending(""))
	}
}

func TestTimeRunsWhileTheBrokerIsStopped(t *testing.T) {
	f, st := resumable(t)
	id, _ := f.start("dana", everyday...)
	f.clock.Advance(2 * time.Hour)
	f.restart(st)
	tok := f.b.Resumed()[0].Token
	wantStatus(t, f.b.Call(f.ctx, tok, journal.Planner, "mail", "list", nil), broker.Denied, "")
	if got := strings.Join(f.decisions(), " "); !strings.HasSuffix(got, "started access_ended denied") {
		t.Fatal(got)
	}
	if _, err := f.b.EndTask(f.ctx, id, ""); err == nil {
		t.Fatal("it was still running")
	}
	rep := f.replay()
	if !rep.OK() || rep.Receipts != 1 {
		t.Fatalf("%d receipts, %v", rep.Receipts, rep.Problems)
	}

	// Setting the clock back does not buy time.
	f.start("dana", everyday...)
	f.clock.Advance(-3 * time.Hour)
	f.restart(st)
	if e := f.lastStart(); len(f.b.Resumed()) != 0 || !strings.Contains(e.Reason, "clock") {
		t.Fatalf("%+v", e)
	}
}

func TestAnActionCutOffByARestartIsReported(t *testing.T) {
	f, st := resumable(t)
	_, tok := f.start("dana", everyday...)
	f.b.Call(f.ctx, tok, journal.Planner, "mail", "list", nil)
	// The machine stops between the record that allows an action and the one
	// that says what came of it.
	records := f.log.Records()
	f.log = &journal.Memory{}
	for _, rec := range records[:len(records)-1] {
		f.log.Append(f.ctx, rec)
	}
	st.log = f.log
	f.restart(st)
	if len(f.b.Resumed()) != 1 {
		t.Fatal("the task did not come back")
	}
	rep := f.replay()
	if !rep.OK() || len(rep.Warnings) != 1 || !strings.Contains(rep.Warnings[0].What, "no outcome was recorded before the broker restarted") {
		t.Fatalf("%v %v", rep.Problems, rep.Warnings)
	}
}

func TestALogThatCannotBeReadEndsEverything(t *testing.T) {
	f, st := resumable(t)
	f.start("dana", everyday...)
	st.fail = errors.New("the saved state was changed")
	f.restart(st)
	if e := f.lastStart(); len(f.b.Resumed()) != 0 || !strings.Contains(e.Reason, "Nothing could be picked up: the saved state was changed") {
		t.Fatalf("%+v", e)
	}
}
