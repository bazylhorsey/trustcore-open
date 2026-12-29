// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

package broker

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/bazylhorsey/trustcore-open/journal"
	"github.com/bazylhorsey/trustcore-open/label"
	"github.com/bazylhorsey/trustcore-open/receipt"
	"github.com/bazylhorsey/trustcore-open/token"
)

// State lets a broker pick up its running tasks after a restart. Without
// one, a restart ends every task.
//
// The log stays the authority. What is saved only fills in what the log
// leaves out on purpose, such as the text of a message that is waiting for
// approval, and all of it is checked against the log before it is used. A
// task the log says has ended stays ended, whatever was saved. An action
// that was waiting goes on waiting only if the tool still describes it, to
// the letter, the way it was described when the log recorded it.
//
// What is saved holds content and decides what may be resumed. An
// implementation must keep it private and must notice if it was changed.
type State interface {
	// Save replaces what was saved before. If it fails the broker carries on:
	// the cost is that less can be resumed.
	Save(data []byte) error

	// Load returns what was last saved, or nil if there is nothing.
	Load() ([]byte, error)

	// History calls each for every record of the log from the given index to
	// the last, in order. It must return an error if any of them is not what
	// the log's signed checkpoint says it is.
	History(ctx context.Context, from uint64, each func(index uint64, record []byte) error) error
}

// Resumed is a task that was picked up after a restart.
type Resumed struct {
	Task    string
	Token   string // a new token; the ones from before the restart are void
	Who     string
	Request string
	Scopes  []token.Scope
	Expires time.Time // may have passed while the broker was stopped
}

const stateType = "broker-state/v1"

type savedState struct {
	Type  string      `json:"type"`
	Tasks []savedTask `json:"tasks"`
}

type savedTask struct {
	Grant   token.Grant      `json:"grant"`
	Plan    uint64           `json:"plan"`      // index of the plan_approved record
	Leaf    string           `json:"plan_hash"` // and its hash in the log
	Request string           `json:"request,omitempty"`
	Sources []receipt.Source `json:"sources,omitempty"`
	Outputs []receipt.Source `json:"outputs,omitempty"`
	Waiting []savedPending   `json:"waiting,omitempty"`
}

type savedPending struct {
	ID     string                 `json:"id"`
	Entry  uint64                 `json:"entry"` // index of the needs_approval record
	Grant  token.Grant            `json:"grant"`
	Values map[string]any         `json:"values"`
	Labels map[string]label.Label `json:"labels"`
}

// resumed is how a task that was picked up appears in the "started" record.
type resumed struct {
	Task    string   `json:"task"`
	Waiting []uint64 `json:"waiting,omitempty"` // needs_approval records that can still be answered
}

// save writes down what the running tasks would need after a restart.
func (b *Broker) save() {
	if b.state == nil {
		return
	}
	// One at a time, and each with the latest, so that an older state never
	// replaces a newer one.
	b.saveMu.Lock()
	defer b.saveMu.Unlock()
	st := savedState{Type: stateType, Tasks: []savedTask{}}
	b.mu.Lock()
	for _, t := range b.tasks {
		if t.done || !t.logged {
			continue
		}
		s := savedTask{Grant: t.grant, Plan: t.plan, Leaf: hex.EncodeToString(t.planLeaf[:]), Request: t.request, Sources: t.sources, Outputs: t.outputs}
		for _, p := range b.approvals {
			if p.Task == t.id {
				s.Waiting = append(s.Waiting, savedPending{ID: p.ID, Entry: p.Entry, Grant: p.grant, Values: p.values, Labels: p.Labels})
			}
		}
		sort.Slice(s.Waiting, func(i, j int) bool { return s.Waiting[i].Entry < s.Waiting[j].Entry })
		st.Tasks = append(st.Tasks, s)
	}
	b.mu.Unlock()
	sort.Slice(st.Tasks, func(i, j int) bool { return st.Tasks[i].Plan < st.Tasks[j].Plan })
	if data, err := json.Marshal(st); err == nil {
		_ = b.state.Save(data)
	}
}

// past is what the log says about one task since its plan was approved.
type past struct {
	saved     savedTask
	seen      bool // the plan's record is there and is the one that was saved
	over      bool // it ended, or an earlier restart did not pick it up
	roll      receipt.Roll
	approvals []receipt.Approval
	open      map[uint64]journal.Entry // requests nobody has answered
}

// resume restores the tasks that were running, as far as the log bears them
// out. It returns how they appear in the "started" record. On an error
// nothing is restored.
func (b *Broker) resume(ctx context.Context) ([]resumed, error) {
	data, err := b.state.Load()
	if err != nil || data == nil {
		return nil, err
	}
	var st savedState
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil || st.Type != stateType {
		return nil, errors.New("the saved state cannot be read")
	}
	if len(st.Tasks) == 0 {
		return nil, nil
	}
	tasks, from := map[string]*past{}, st.Tasks[0].Plan
	for _, s := range st.Tasks {
		tasks[s.Grant.TaskID] = &past{saved: s, open: map[uint64]journal.Entry{}}
		from = min(from, s.Plan)
	}
	last := ""
	if err := b.state.History(ctx, from, func(i uint64, raw []byte) error {
		switch journal.TypeOf(raw) {
		case receipt.StatementType:
			var r receipt.Statement
			if journal.Unmarshal(raw, &r) == nil && tasks[r.Task] != nil {
				tasks[r.Task].over = true
			}
			return nil
		case journal.EntryType:
		default:
			return nil
		}
		e, err := journal.Decode(raw)
		if err != nil {
			return fmt.Errorf("record %d of the log cannot be read", i)
		}
		last = max(last, e.Time)
		if e.Decision == journal.Started {
			for id, p := range tasks {
				if p.seen {
					p.restarted(e, id)
				}
			}
			return nil
		}
		if p := tasks[e.Task]; p != nil {
			p.read(i, raw, e)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	// The end of a grant is a time. If the clock was set back, there is no
	// telling when that is.
	if journal.Stamp(b.now()) < last {
		return nil, errors.New("the clock is earlier than the last record in the log")
	}

	var out []resumed
	for _, s := range st.Tasks {
		p := tasks[s.Grant.TaskID]
		if !p.seen || p.over {
			continue
		}
		tok, err := token.Mint(s.Grant, b.secret)
		if err != nil {
			return nil, err
		}
		t := &task{id: s.Grant.TaskID, who: s.Grant.User, request: s.Request, tokenID: s.Grant.TokenID, expires: time.Unix(s.Grant.ExpiresAt, 0),
			grant: s.Grant, plan: s.Plan, planLeaf: [32]byte(mustHex(s.Leaf)), logged: true,
			roll: p.roll, approvals: p.approvals, sources: s.Sources, outputs: s.Outputs}
		r := resumed{Task: t.id}
		for _, w := range s.Waiting {
			if held, ok := b.revive(w, p.open); ok {
				b.approvals[w.ID] = held
				r.Waiting = append(r.Waiting, w.Entry)
			}
		}
		b.tasks[t.id] = t
		b.resumed = append(b.resumed, Resumed{Task: t.id, Token: tok, Who: t.who, Request: t.request, Scopes: s.Grant.Scopes, Expires: t.expires})
		out = append(out, r)
	}
	return out, nil
}

// read takes in one of the task's records.
func (p *past) read(i uint64, raw []byte, e journal.Entry) {
	leaf := journal.LeafHash(raw)
	if e.Decision == journal.PlanApproved {
		// The record's hash covers everything in it: who approved the plan,
		// what it grants and until when.
		p.seen = i == p.saved.Plan && hex.EncodeToString(leaf[:]) == p.saved.Leaf
	}
	p.roll.Add(i, leaf)
	switch e.Decision {
	case journal.AccessEnded:
		p.over = true
	case journal.NeedsApproval:
		p.open[i] = e
	case journal.Approved, journal.Declined:
		if e.Ref != nil {
			delete(p.open, *e.Ref)
		}
		if e.Decision == journal.Approved && len(p.approvals) < maxListed {
			p.approvals = append(p.approvals, receipt.Approval{By: e.Who, Time: e.Time, Entry: i, Action: e.Verb + " " + e.Resource})
		}
	}
}

// revive puts an action back in front of a person if it is still, exactly,
// the one the log says was waiting.
func (b *Broker) revive(w savedPending, open map[uint64]journal.Entry) (*pending, bool) {
	e, ok := open[w.Entry]
	tool := b.tools[e.Tool]
	if !ok || tool == nil {
		return nil, false
	}
	action, err := tool.Describe(e.Verb, w.Values)
	if err != nil {
		return nil, false
	}
	now := journal.Entry{Resource: action.Resource, Effect: string(action.Effect), Also: touches(action.Also), Labels: w.Labels,
		Payload: action.Payload, Args: journal.Loggable(w.Values, w.Labels, action.Payload),
		Detail: map[string]any{"approval": w.ID, "preview": loggedPreview(action.Preview)}}
	then := journal.Entry{Resource: e.Resource, Effect: e.Effect, Also: e.Also, Labels: e.Labels, Payload: e.Payload, Args: e.Args, Detail: e.Detail}
	if !same(now, then) || w.Grant.TaskID != e.Task {
		return nil, false
	}
	return &pending{grant: w.Grant, values: w.Values, action: action, Approval: Approval{ID: w.ID, Task: e.Task, Actor: e.Actor, Tool: e.Tool,
		Verb: e.Verb, Resource: e.Resource, Effect: action.Effect, Preview: action.Preview, Reason: e.Reason, Labels: w.Labels, Entry: w.Entry, Asked: e.Time}}, true
}

// same reports whether two records say the same, however they were built.
func same(a, b journal.Entry) bool {
	x, xerr := json.Marshal(a)
	y, yerr := json.Marshal(b)
	if xerr != nil || yerr != nil {
		return false
	}
	var u, v any
	if json.Unmarshal(x, &u) != nil || json.Unmarshal(y, &v) != nil {
		return false
	}
	x, _ = json.Marshal(u) // maps are written in key order
	y, _ = json.Marshal(v)
	return bytes.Equal(x, y)
}

// restarted takes in the record of an earlier restart. The task went on only
// if that record says so, and so did each of its waiting requests.
func (p *past) restarted(e journal.Entry, id string) {
	raw, err := json.Marshal(e.Detail["resumed"])
	var list []resumed
	if err == nil && json.Unmarshal(raw, &list) == nil {
		for _, r := range list {
			if r.Task != id {
				continue
			}
			for i := range p.open {
				if !slices.Contains(r.Waiting, i) {
					delete(p.open, i)
				}
			}
			return
		}
	}
	p.over = true
}

func mustHex(s string) []byte {
	raw, _ := hex.DecodeString(s) // it equalled the hash of a record
	return raw
}
