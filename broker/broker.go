// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

// Package broker is the one door every agent action goes through.
//
// The broker holds no model and makes no judgment a model could influence.
// For each call it checks the task's token, resolves handles together with
// their labels, asks the tool what the call would touch, and applies the
// policy. The call then runs, waits for a person, or is refused. Every
// outcome is written to the activity log, and the record that allows an
// action is written before the action runs.
//
// Tokens are signed with a key that is created in memory when the broker
// starts and is never written anywhere. Restarting the broker therefore voids
// every token. By default it ends every task too: working state is in memory,
// and failing closed is the safe way to lose it. A broker that is given a
// State picks up the tasks the log says were still running, and makes new
// tokens for them.
package broker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/bazylhorsey/trustcore-open/journal"
	"github.com/bazylhorsey/trustcore-open/label"
	"github.com/bazylhorsey/trustcore-open/policy"
	"github.com/bazylhorsey/trustcore-open/receipt"
	"github.com/bazylhorsey/trustcore-open/token"
)

// Limits on how long a task's grant may last.
const (
	DefaultTTL = time.Hour
	MaxTTL     = 24 * time.Hour
)

// maxListed bounds the sources, outputs and approvals written on one receipt.
const maxListed = 300

// Config sets up a Broker.
type Config struct {
	// Log is where every decision is written. Required.
	Log journal.Log

	// Origin is the log's name, copied onto receipts.
	Origin string

	// Tools are the things agents can act through.
	Tools []Tool

	// Release describes what this box is running. It is written to the log
	// when the broker starts and copied onto every receipt.
	Release receipt.Release

	// Extra is an optional second set of rules, for example an office's own
	// (see package officerules). It is consulted only for calls of a task
	// that the built-in rules already let through, and it can only tighten:
	// refuse a call, or make it wait for a person. The built-in rules
	// (policy.Default) always apply and cannot be replaced. Say which rules
	// these are in Release.Policy, so that the log and receipts do too.
	Extra policy.Evaluator

	// Handles holds untrusted values. Default: a new store.
	Handles *label.Store

	// PersonActions are tool verbs a signed-in person may use directly,
	// outside any task (uploading a document, changing who has access). The
	// calling application must have authenticated the person.
	PersonActions []Direct

	// SystemActions are tool verbs the system may use on its own, outside any
	// task. They can never send anything outside the office.
	SystemActions []Direct

	// State, when set, lets tasks survive a restart. See State. Resumed
	// lists the ones that did.
	State State

	// Now returns the current time. Default: time.Now.
	Now func() time.Time
}

// Plan is what a person approves to start a task.
type Plan struct {
	Who     string        // the person approving, and for whom the task runs. Required.
	Request string        // the person's own words
	Summary string        // what will be done, in plain words
	Scopes  []token.Scope // exactly what the task may do
	TTL     time.Duration // how long the grant lasts. Default one hour, at most a day.
}

type task struct {
	id        string
	who       string
	request   string
	tokenID   string
	grant     token.Grant
	plan      uint64   // index of its plan_approved record
	planLeaf  [32]byte // and that record's hash in the log
	logged    bool     // the plan's record is written
	expires   time.Time
	done      bool
	roll      receipt.Roll
	approvals []receipt.Approval
	sources   []receipt.Source
	outputs   []receipt.Source
	dropped   int
	inflight  sync.WaitGroup // actions of this task that are running right now
}

type pending struct {
	Approval
	grant  token.Grant
	values map[string]any
	action Action
}

// Broker is the reference monitor. It is safe for concurrent use.
type Broker struct {
	log     journal.Log
	origin  string
	tools   map[string]Tool
	release receipt.Release
	rules   policy.Rules     // the built-in rules; always applied
	extra   policy.Evaluator // optional; can only tighten
	handles *label.Store
	person  map[Direct]bool
	system  map[Direct]bool
	now     func() time.Time
	secret  []byte
	state   State
	resumed []Resumed

	saveMu sync.Mutex // held while the state is saved; taken before mu

	logMu sync.Mutex // serializes appends, so per-task digests follow log order

	mu        sync.Mutex // guards the maps below; never held while appending or running a tool
	tasks     map[string]*task
	approvals map[string]*pending
	revoked   map[string]bool
}

// New starts a broker and writes a "started" record to the log.
func New(ctx context.Context, cfg Config) (*Broker, error) {
	if cfg.Log == nil {
		return nil, errors.New("broker: a log is required")
	}
	b := &Broker{
		log: cfg.Log, origin: cfg.Origin, release: cfg.Release, rules: policy.Default(), extra: cfg.Extra, handles: cfg.Handles, now: cfg.Now,
		tools: map[string]Tool{}, person: map[Direct]bool{}, system: map[Direct]bool{},
		tasks: map[string]*task{}, approvals: map[string]*pending{}, revoked: map[string]bool{},
		secret: make([]byte, 32), state: cfg.State,
	}
	if b.handles == nil {
		b.handles = label.NewStore()
	}
	if b.now == nil {
		b.now = time.Now
	}
	if _, err := rand.Read(b.secret); err != nil {
		return nil, fmt.Errorf("broker: %w", err)
	}
	for _, t := range cfg.Tools {
		if _, dup := b.tools[t.Name()]; dup || t.Name() == "" {
			return nil, fmt.Errorf("broker: tool name %q is empty or used twice", t.Name())
		}
		b.tools[t.Name()] = t
	}
	for _, d := range cfg.PersonActions {
		b.person[d] = true
	}
	for _, d := range cfg.SystemActions {
		b.system[d] = true
	}
	// The log says what this broker lets people and the system do outside a
	// task, so that every direct action in it can be checked against the list.
	detail := map[string]any{"release": cfg.Release,
		"direct": map[string]any{"person": listed(b.person), "system": listed(b.system)}}
	reason := "The broker started. Any access granted before this point has ended."
	if b.state != nil {
		carried, err := b.resume(ctx)
		switch {
		case err != nil:
			b.tasks, b.approvals, b.resumed = map[string]*task{}, map[string]*pending{}, nil
			detail["not_resumed"] = truncate(err.Error(), 300)
			reason += " Nothing could be picked up: " + truncate(err.Error(), 300)
		case len(carried) > 0:
			detail["resumed"] = carried
			reason = "The broker started and picked up"
			for i, r := range carried {
				if i > 0 {
					reason += ","
				}
				reason += " " + r.Task
			}
			reason += ". Any other access granted before this point has ended."
		}
	}
	if _, err := b.record(ctx, journal.Entry{Decision: journal.Started, Actor: journal.System, Reason: reason, Detail: detail}); err != nil {
		return nil, fmt.Errorf("broker: cannot write to the log: %w", err)
	}
	b.save()
	return b, nil
}

// Resumed lists the tasks picked up from before the last restart. A grant
// whose time ran out in the meantime is among them, so that it gets its
// receipt: call Sweep or EndTask to end it.
func (b *Broker) Resumed() []Resumed { return append([]Resumed(nil), b.resumed...) }

// listed returns a set of direct actions in a fixed order.
func listed(set map[Direct]bool) []Direct {
	out := make([]Direct, 0, len(set))
	for d := range set {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Tool != out[j].Tool {
			return out[i].Tool < out[j].Tool
		}
		return out[i].Verb < out[j].Verb
	})
	return out
}

// touches is the logged form of what else an action touches.
func touches(also []Access) []journal.Touch {
	if len(also) == 0 {
		return nil
	}
	out := make([]journal.Touch, len(also))
	for i, a := range also {
		out[i] = journal.Touch{Resource: a.Resource, Verb: a.Verb}
	}
	return out
}

// Handles returns the store that holds untrusted values for this broker.
func (b *Broker) Handles() *label.Store { return b.handles }

func newID(prefix string) string {
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		panic(err)
	}
	return prefix + hex.EncodeToString(raw)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// record writes one activity record and folds it into its task's receipt.
// A caller that needs to quote the record's time elsewhere sets e.Time first.
func (b *Broker) record(ctx context.Context, e journal.Entry) (uint64, error) {
	e.Type = journal.EntryType
	if e.Time == "" {
		e.Time = journal.Stamp(b.now())
	}
	e.Reason = truncate(e.Reason, 2000)
	raw, err := journal.Encode(e)
	if err != nil {
		// Too large. The record of a start or of an approved plan is what
		// later actions are checked against, so it is written whole or not at
		// all: a plan too large to record does not start a task.
		if e.Decision == journal.Started || e.Decision == journal.PlanApproved {
			return 0, err
		}
		// For any other record the arguments are already bounded (see
		// journal.Loggable) and are left alone, so that a call is logged the
		// same way at every step. Drop the detail and shorten the reason
		// instead. If the record still does not fit, it is not written, and
		// nothing runs without its record.
		e.Detail = map[string]any{"shortened": true}
		e.Reason = truncate(e.Reason, 500)
		if raw, err = journal.Encode(e); err != nil {
			return 0, err
		}
	}
	// A record is durable before it counts. The context passed to the log is
	// not the caller's: a caller that gives up must not leave a decision unrecorded.
	b.logMu.Lock()
	defer b.logMu.Unlock()
	idx, err := b.log.Append(context.WithoutCancel(ctx), raw)
	if err != nil {
		return 0, err
	}
	if e.Task != "" {
		b.mu.Lock()
		if t := b.tasks[e.Task]; t != nil {
			leaf := journal.LeafHash(raw)
			t.roll.Add(idx, leaf)
			if e.Decision == journal.PlanApproved {
				t.plan, t.planLeaf, t.logged = idx, leaf, true
			}
		}
		b.mu.Unlock()
	}
	return idx, nil
}

// refuse records a denial and returns it.
func (b *Broker) refuse(ctx context.Context, e journal.Entry, reason string) Outcome {
	e.Decision, e.Reason = journal.Denied, reason
	idx, err := b.record(ctx, e)
	if err != nil {
		return Outcome{Status: Denied, Reason: reason + " (and the activity log could not be written: " + err.Error() + ")"}
	}
	return Outcome{Status: Denied, Reason: reason, Entry: idx}
}

// anyHidden reports whether any argument carried content or private data.
func anyHidden(labels map[string]label.Label) bool {
	for _, l := range labels {
		if journal.Hidden(l) {
			return true
		}
	}
	return false
}

// refuseArgs records that a tool could not use the arguments it was given.
// A tool's complaint often quotes the offending value. When that value may be
// content, the person at the screen still gets the full message, but the log
// only commits to it.
func (b *Broker) refuseArgs(ctx context.Context, e journal.Entry, labels map[string]label.Label, cause error) Outcome {
	if !anyHidden(labels) {
		return b.refuse(ctx, e, cause.Error())
	}
	e.Labels = labels
	e.Detail = map[string]any{"error": journal.Commitment(cause.Error())}
	out := b.refuse(ctx, e, "the tool could not use these arguments, some of which came from content")
	out.Reason = cause.Error()
	return out
}

// loggedError is how a tool's error text is written to the log. It is copied
// only when it is short, the tool's own words, and no argument of the call
// carried content.
func loggedError(err error, labels map[string]label.Label, hasPayload bool) any {
	text := err.Error()
	var content ContentError
	if hasPayload || errors.As(err, &content) || anyHidden(labels) || len(text) > journal.MaxInline {
		return journal.Commitment(text)
	}
	return text
}

// loggedPreview is what the log keeps of an approval screen: its title and a
// commitment to the whole of it. The fields can quote content, so they are
// not copied.
func loggedPreview(p Preview) map[string]any {
	return map[string]any{"title": p.Title, "reversible": p.Reversible, "digest": journal.Commitment(p)["$digest"]}
}

func (b *Broker) verifier() token.Verifier {
	return token.Verifier{Secret: b.secret, Now: b.now, IsRevoked: func(id string) bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.revoked[id]
	}}
}

// StartTask begins a task after a person has approved its plan. It returns
// the task id and the token the task's agents must present on every call.
func (b *Broker) StartTask(ctx context.Context, p Plan) (taskID, tok string, err error) {
	b.expire(ctx)
	if p.Who == "" {
		return "", "", errors.New("broker: a plan must be approved by a named person")
	}
	if len(p.Scopes) == 0 {
		return "", "", errors.New("broker: a plan must grant something")
	}
	for _, s := range p.Scopes {
		if err := token.ValidResource(s.Resource); err != nil {
			return "", "", err
		}
		if len(s.Verbs) == 0 {
			return "", "", fmt.Errorf("broker: the grant on %s names no verbs", s.Resource)
		}
	}
	ttl := p.TTL
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	if ttl > MaxTTL {
		return "", "", fmt.Errorf("broker: a grant may last at most %s", MaxTTL)
	}
	now := b.now()
	taskID = newID("task_")
	grant := token.New(taskID, p.Scopes, ttl, now, p.Who)
	tok, err = token.Mint(grant, b.secret)
	if err != nil {
		return "", "", err
	}
	b.mu.Lock()
	b.tasks[taskID] = &task{id: taskID, who: p.Who, request: p.Request, tokenID: grant.TokenID, expires: time.Unix(grant.ExpiresAt, 0), grant: grant}
	b.mu.Unlock()

	// The grant goes into the log as data, so that a verifier can check every
	// later action of the task against it.
	detail := map[string]any{"scopes": grant.Scopes, "expires": journal.Stamp(time.Unix(grant.ExpiresAt, 0))}
	if p.Request != "" {
		// The person's own words are theirs. The log commits to them; it does not copy them.
		detail["request"] = journal.Commitment(p.Request)
	}
	_, err = b.record(ctx, journal.Entry{Decision: journal.PlanApproved, Actor: journal.Person, Who: p.Who, Task: taskID,
		Reason: p.Summary, Detail: detail})
	if err != nil {
		b.mu.Lock()
		delete(b.tasks, taskID)
		b.revoked[grant.TokenID] = true
		b.mu.Unlock()
		return "", "", fmt.Errorf("broker: the plan could not be logged, so the task did not start: %w", err)
	}
	b.save()
	return taskID, tok, nil
}

// agent reports whether actor names one of a task's agents. A task's calls
// are made for its planner or its reader. "person" and "system" are how the
// log marks decisions that did not come from a model, so a caller may not
// claim them here.
func agent(actor string) bool { return actor == journal.Planner || actor == journal.Reader }

// Delegate makes a narrower token for a sub-agent of the same task. The new
// token can do no more than the one presented, and ends when its parent does.
func (b *Broker) Delegate(ctx context.Context, tok, actor string, scopes []token.Scope, ttl time.Duration) (string, error) {
	b.expire(ctx)
	if !agent(actor) {
		err := fmt.Errorf("broker: a task's calls are made for its planner or its reader, not for %q", actor)
		b.refuse(ctx, journal.Entry{Actor: journal.System, Verb: "delegate"}, err.Error())
		return "", err
	}
	grant, err := b.verifier().Verify(tok)
	if err != nil {
		b.refuse(ctx, journal.Entry{Actor: actor, Verb: "delegate"}, err.Error())
		return "", err
	}
	base := journal.Entry{Actor: actor, Who: grant.User, Task: grant.TaskID, Verb: "delegate"}
	for _, s := range scopes {
		if err := token.ValidResource(s.Resource); err != nil {
			b.refuse(ctx, base, err.Error())
			return "", err
		}
	}
	child, err := token.Attenuate(grant, scopes, ttl, b.now())
	if err != nil {
		b.refuse(ctx, base, err.Error())
		return "", err
	}
	out, err := token.Mint(child, b.secret)
	if err != nil {
		return "", err
	}
	base.Decision, base.Reason = journal.Delegated, "A narrower grant was made for a sub-agent"
	base.Detail = map[string]any{"scopes": child.Scopes}
	if _, err := b.record(ctx, base); err != nil {
		b.mu.Lock()
		b.revoked[child.TokenID] = true
		b.mu.Unlock()
		return "", fmt.Errorf("broker: the delegation could not be logged, so it was not made: %w", err)
	}
	return out, nil
}

// Call is the one door. An agent presents its task's token and asks for one
// action through one tool. Arguments may be literals or handle references.
//
// actor says which of the task's agents the call is made for: journal.Planner
// or journal.Reader. It is written to the log and decides nothing.
func (b *Broker) Call(ctx context.Context, tok, actor, toolName, verb string, args map[string]any) Outcome {
	b.expire(ctx)
	if !agent(actor) {
		return b.refuse(ctx, journal.Entry{Actor: journal.System, Tool: toolName, Verb: verb},
			fmt.Sprintf("a task's calls are made for its planner or its reader, not for %q", actor))
	}
	grant, err := b.verifier().Verify(tok)
	if err != nil {
		return b.refuse(ctx, journal.Entry{Actor: actor, Tool: toolName, Verb: verb}, err.Error())
	}
	base := journal.Entry{Actor: actor, Who: grant.User, Task: grant.TaskID, Tool: toolName, Verb: verb}

	tool := b.tools[toolName]
	if tool == nil {
		return b.refuse(ctx, base, fmt.Sprintf("there is no tool called %s", toolName))
	}
	// Handles belong to the task that was given them; another task's handle does not resolve.
	values, labels, err := label.Resolve(args, b.handles, grant.TaskID)
	if err != nil {
		return b.refuse(ctx, base, err.Error())
	}
	action, err := tool.Describe(verb, values)
	if err != nil {
		return b.refuseArgs(ctx, base, labels, err)
	}
	if err := token.ValidResource(action.Resource); err != nil {
		return b.refuseArgs(ctx, base, labels, err)
	}
	base.Resource, base.Effect, base.Also = action.Resource, string(action.Effect), touches(action.Also)
	base.Args, base.Labels, base.Payload = journal.Loggable(values, labels, action.Payload), labels, action.Payload

	verdict := b.judge(grant, toolName, verb, action, values, labels)
	if !verdict.Allow {
		return b.refuse(ctx, base, verdict.Reason())
	}

	if verdict.NeedsApproval {
		p := &pending{grant: grant, values: values, action: action, Approval: Approval{
			ID: newID("apr_"), Task: grant.TaskID, Actor: actor, Tool: toolName, Verb: verb,
			Resource: action.Resource, Effect: action.Effect, Preview: action.Preview, Reason: verdict.Reason(), Labels: labels}}
		base.Decision, base.Reason = journal.NeedsApproval, verdict.Reason()
		base.Detail = map[string]any{"approval": p.ID, "preview": loggedPreview(action.Preview)}
		base.Time = journal.Stamp(b.now())
		idx, err := b.record(ctx, base)
		if err != nil {
			return Outcome{Status: Failed, Reason: "the request could not be logged, so nothing was done: " + err.Error()}
		}
		p.Entry, p.Asked = idx, base.Time
		b.mu.Lock()
		b.approvals[p.ID] = p
		b.mu.Unlock()
		b.save()
		return Outcome{Status: Pending, Reason: verdict.Reason(), Entry: idx, Approval: p.ID}
	}
	return b.run(ctx, base, tool, action, values, nil, "")
}

// judge puts one call of a task to the rules: the built-in ones first, then
// any the office added.
func (b *Broker) judge(grant token.Grant, tool, verb string, action Action, values map[string]any, labels map[string]label.Label) policy.Verdict {
	req := policy.Request{Who: grant.User, Time: b.now(), Tool: tool, Verb: verb, Resource: action.Resource, Effect: action.Effect,
		Args: values, Labels: labels, Also: action.Also, Payload: action.Payload, ToolAsk: action.Ask}
	if scopes, err := grant.Matching(action.Resource, verb, values); err != nil {
		req.NoScope = err.Error()
	} else {
		// Of the parts of the plan that cover this call, judge it under the one that fits.
		req.Scope = b.rules.Choose(scopes, values)
	}
	// Anything the call touches implicitly must be granted too. When the call
	// itself is not, that is all the agent is told: where a link leads is not
	// for one that may not follow it.
	for _, also := range action.Also {
		if req.Scope == nil {
			break
		}
		if err := token.ValidResource(also.Resource); err != nil {
			req.Missing = append(req.Missing, err.Error())
		} else if _, err := grant.FindScope(also.Resource, also.Verb, nil); err != nil {
			req.Missing = append(req.Missing, fmt.Sprintf("this task has no grant to %s %s", also.Verb, also.Resource))
		}
	}
	verdict := b.rules.Evaluate(req)
	if verdict.Allow && b.extra != nil {
		verdict = policy.Tighten(verdict, b.extra.Evaluate(req))
	}
	return verdict
}

// run writes the "allowed" record, runs the tool, and writes what happened.
func (b *Broker) run(ctx context.Context, base journal.Entry, tool Tool, action Action, values map[string]any,
	ref *uint64, approvedBy string) Outcome {
	if base.Task != "" {
		// An action belongs to a running task. EndTask waits for the ones in flight.
		b.mu.Lock()
		t := b.tasks[base.Task]
		if t == nil || t.done {
			b.mu.Unlock()
			return b.refuse(ctx, base, "this task's access has ended")
		}
		t.inflight.Add(1)
		b.mu.Unlock()
		defer t.inflight.Done()
	}
	allowed := base
	allowed.Decision, allowed.Ref = journal.Allowed, ref
	switch {
	case approvedBy != "":
		allowed.Reason = "approved by " + approvedBy
	case base.Task != "":
		allowed.Reason = "within this task's grant"
	case base.Actor == journal.Person:
		allowed.Reason = "done directly by " + base.Who
	default:
		allowed.Reason = "a listed system action"
	}
	allowed.Detail = nil
	idx, err := b.record(ctx, allowed)
	if err != nil {
		// Nothing runs without its record.
		return Outcome{Status: Failed, Reason: "the action could not be logged, so it did not run: " + err.Error()}
	}

	after := journal.Entry{Actor: base.Actor, Who: base.Who, Task: base.Task, Tool: base.Tool, Verb: base.Verb,
		Resource: base.Resource, Effect: base.Effect, Ref: &idx}
	res, err := tool.Execute(ctx, base.Verb, values)
	if err != nil {
		after.Decision, after.Reason = journal.Failed, "the tool reported an error"
		after.Detail = map[string]any{"error": loggedError(err, base.Labels, len(base.Payload) > 0)}
		last, lerr := b.record(ctx, after)
		if lerr != nil {
			last = idx
		}
		return Outcome{Status: Failed, Reason: err.Error(), Entry: last}
	}

	output := map[string]any{}
	for k, v := range res.Output {
		output[k] = v
	}
	if len(res.Untrusted) > 0 {
		refs := map[string]any{}
		for key, v := range res.Untrusted {
			l := label.FromContent(action.Resource+"#"+key, res.Sensitivity)
			for _, s := range res.Senders {
				if s == key {
					l.Kind = label.Sender
				}
			}
			refs[key] = b.handles.Put(base.Task, v, l)
		}
		output["handles"] = refs
	}

	summary := res.Summary
	if summary == "" {
		summary = base.Verb + " " + base.Resource
	}
	if approvedBy != "" {
		summary += " (approved by " + approvedBy + ")"
	}
	after.Decision, after.Reason = journal.Executed, summary
	if len(res.Sources) > 0 || len(res.Outputs) > 0 {
		after.Detail = map[string]any{"sources": len(res.Sources), "outputs": len(res.Outputs)}
		// The log holds only how many there were, so they are saved first.
		b.mu.Lock()
		if t := b.tasks[base.Task]; t != nil {
			t.sources, t.dropped = appendSources(t.sources, res.Sources, t.dropped)
			t.outputs, t.dropped = appendSources(t.outputs, res.Outputs, t.dropped)
		}
		b.mu.Unlock()
		if base.Task != "" {
			b.save()
		}
	}
	last, lerr := b.record(ctx, after)
	if lerr != nil {
		// The action ran and its "allowed" record is in the log, but the outcome
		// could not be written. Say so rather than report a clean success.
		return Outcome{Status: Failed, Reason: "the action ran, but its result could not be logged: " + lerr.Error(), Output: output, Entry: idx}
	}
	return Outcome{Status: Executed, Reason: summary, Output: output, Entry: last}
}

func appendSources(list, more []receipt.Source, dropped int) ([]receipt.Source, int) {
next:
	for _, s := range more {
		for _, have := range list {
			if have == s {
				continue next
			}
		}
		if len(list) >= maxListed {
			dropped++
			continue
		}
		list = append(list, s)
	}
	return list, dropped
}

// Pending lists the actions waiting for a person. An empty task id lists all of them.
func (b *Broker) Pending(taskID string) []Approval {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []Approval
	for _, p := range b.approvals {
		if taskID == "" || p.Task == taskID {
			out = append(out, p.Approval)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Entry < out[j].Entry })
	return out
}

// take removes a pending approval so that exactly one decision is ever made on it.
func (b *Broker) take(id string) (*pending, *task) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.approvals[id]
	if p == nil {
		return nil, nil
	}
	delete(b.approvals, id)
	return p, b.tasks[p.Task]
}

// Approve records a person's yes and runs exactly the action they were
// shown. The values that run are the ones stored when the action was parked;
// nothing can be changed between the preview and the run.
func (b *Broker) Approve(ctx context.Context, approvalID, by string) Outcome {
	b.expire(ctx)
	if by == "" {
		return Outcome{Status: Denied, Reason: "an approval must come from a named person"}
	}
	p, t := b.take(approvalID)
	if p == nil {
		return Outcome{Status: Denied, Reason: "there is no pending approval with that id"}
	}
	base := journal.Entry{Actor: p.Actor, Who: p.grant.User, Task: p.Task, Tool: p.Tool, Verb: p.Verb,
		Resource: p.Resource, Effect: string(p.Effect), Also: touches(p.action.Also),
		Args: journal.Loggable(p.values, p.Labels, p.action.Payload), Labels: p.Labels, Payload: p.action.Payload}

	// The grant must still be good at the moment of approval.
	b.mu.Lock()
	late := t == nil || t.done || !b.now().Before(time.Unix(p.grant.ExpiresAt, 0)) || b.revoked[p.grant.TokenID]
	for _, id := range p.grant.Lineage {
		late = late || b.revoked[id]
	}
	b.mu.Unlock()
	if late {
		e := base
		e.Actor, e.Who, e.Ref = journal.Person, by, &p.Entry
		return b.refuse(ctx, e, "the approval came too late: this task's access has ended")
	}
	// So must the rules' answer. An office rule may depend on the hour, and
	// the rules may have changed since if the broker was restarted.
	if v := b.judge(p.grant, p.Tool, p.Verb, p.action, p.values, p.Labels); !v.Allow {
		e := base
		e.Actor, e.Who, e.Ref = journal.Person, by, &p.Entry
		return b.refuse(ctx, e, v.Reason())
	}

	yes := base
	yes.Decision, yes.Actor, yes.Who, yes.Ref = journal.Approved, journal.Person, by, &p.Entry
	yes.Reason = by + " approved: " + p.Preview.Title
	yes.Time = journal.Stamp(b.now()) // the receipt quotes this time, so it is fixed here
	idx, err := b.record(ctx, yes)
	if err != nil {
		return Outcome{Status: Failed, Reason: "the approval could not be logged, so nothing was done: " + err.Error()}
	}
	b.save()
	b.mu.Lock()
	if len(t.approvals) < maxListed {
		t.approvals = append(t.approvals, receipt.Approval{By: by, Time: yes.Time, Entry: idx, Action: p.Verb + " " + p.Resource})
	} else {
		t.dropped++
	}
	b.mu.Unlock()
	return b.run(ctx, base, b.tools[p.Tool], p.action, p.values, &idx, by)
}

// Decline records a person's no. Nothing runs.
func (b *Broker) Decline(ctx context.Context, approvalID, by string) Outcome {
	b.expire(ctx)
	if by == "" {
		return Outcome{Status: Denied, Reason: "a decision must come from a named person"}
	}
	p, _ := b.take(approvalID)
	if p == nil {
		return Outcome{Status: Denied, Reason: "there is no pending approval with that id"}
	}
	idx, err := b.record(ctx, journal.Entry{Decision: journal.Declined, Actor: journal.Person, Who: by, Task: p.Task,
		Tool: p.Tool, Verb: p.Verb, Resource: p.Resource, Effect: string(p.Effect), Ref: &p.Entry,
		Reason: by + " declined: " + p.Preview.Title})
	b.save()
	if err != nil {
		return Outcome{Status: Declined, Reason: "Declined; nothing happened (the activity log could not be written: " + err.Error() + ")"}
	}
	return Outcome{Status: Declined, Reason: "Declined; nothing happened", Entry: idx}
}

// Note records something about a running task that authorizes nothing, such
// as the fact that a reader marked a message as suspicious. A note is written
// to the log as given, so it must not quote content.
func (b *Broker) Note(ctx context.Context, taskID, actor, resource, reason string, detail map[string]any) error {
	if !agent(actor) && actor != journal.System {
		return fmt.Errorf("broker: a note comes from a task's planner, its reader or the system, not from %q", actor)
	}
	b.mu.Lock()
	t := b.tasks[taskID]
	ok := t != nil && !t.done
	who := ""
	if ok {
		who = t.who
	}
	b.mu.Unlock()
	if !ok {
		return errors.New("broker: no running task with that id")
	}
	_, err := b.record(ctx, journal.Entry{Decision: journal.Note, Actor: actor, Who: who, Task: taskID,
		Resource: resource, Reason: reason, Detail: detail})
	return err
}

// EndTask ends a task: its grant is revoked, anything still waiting for a
// person is cancelled, and a receipt statement is written to the log. Actions
// of the task that are already running are allowed to finish first, for as
// long as ctx lasts. It returns the index of the receipt statement.
//
// A tool must not call EndTask for the task it is running under.
func (b *Broker) EndTask(ctx context.Context, taskID, reason string) (uint64, error) {
	return b.endTask(ctx, ctx, taskID, reason)
}

func (b *Broker) endTask(ctx, waitCtx context.Context, taskID, reason string) (uint64, error) {
	b.mu.Lock()
	t := b.tasks[taskID]
	if t == nil || t.done {
		b.mu.Unlock()
		return 0, errors.New("broker: no running task with that id")
	}
	t.done = true
	b.revoked[t.tokenID] = true
	cancelled := 0
	for id, p := range b.approvals {
		if p.Task == taskID {
			delete(b.approvals, id)
			cancelled++
		}
	}
	b.mu.Unlock()

	// No new action can start now. Let the ones already running finish, so
	// that the receipt covers everything the task did.
	drained := make(chan struct{})
	go func() { t.inflight.Wait(); close(drained) }()
	stillRunning := false
	select {
	case <-drained:
	case <-waitCtx.Done():
		stillRunning = true
	}
	b.handles.Drop(taskID)

	if reason == "" {
		reason = "The task finished"
	}
	end := journal.Entry{Decision: journal.AccessEnded, Actor: journal.System, Who: t.who, Task: taskID,
		Reason: reason + "; its access was revoked"}
	if cancelled > 0 || stillRunning {
		end.Detail = map[string]any{}
		if cancelled > 0 {
			end.Detail["cancelled_approvals"] = cancelled
		}
		if stillRunning {
			end.Detail["actions_still_running"] = true
		}
	}
	if _, err := b.record(ctx, end); err != nil {
		return 0, fmt.Errorf("broker: the task ended, but that could not be logged: %w", err)
	}

	b.mu.Lock()
	st := receipt.Statement{Type: receipt.StatementType, Time: journal.Stamp(b.now()), Log: b.origin, Task: taskID,
		Who: t.who, Ended: reason, Release: b.release, Sources: t.sources, Outputs: t.outputs,
		Approvals: t.approvals, Entries: t.roll.Entries()}
	if t.request != "" {
		st.Request = journal.Digest([]byte(t.request))
	}
	delete(b.tasks, taskID)
	b.mu.Unlock()
	b.save()

	raw, err := journal.Encode(st)
	if err != nil {
		// Too many sources to list. Keep the commitment to the records, which is what makes it checkable.
		st.Sources, st.Outputs = nil, nil
		if raw, err = journal.Encode(st); err != nil {
			return 0, err
		}
	}
	b.logMu.Lock()
	defer b.logMu.Unlock()
	idx, err := b.log.Append(context.WithoutCancel(ctx), raw)
	if err != nil {
		return 0, fmt.Errorf("broker: the receipt could not be written: %w", err)
	}
	return idx, nil
}

// expire ends tasks whose grants have run out, so that every task gets an
// "access_ended" record and a receipt even if nobody ends it by hand.
func (b *Broker) expire(ctx context.Context) {
	now := b.now()
	b.mu.Lock()
	var ids []string
	for id, t := range b.tasks {
		if !t.done && !now.Before(t.expires) {
			ids = append(ids, id)
		}
	}
	b.mu.Unlock()
	sort.Strings(ids)
	for _, id := range ids {
		// Don't let one slow tool hold up every other caller.
		waitCtx, cancel := context.WithTimeout(ctx, time.Second)
		_, _ = b.endTask(ctx, waitCtx, id, "The grant expired")
		cancel()
	}
}

// Sweep ends every task whose grant has expired. Calls do this on their own;
// a long-running service can also call Sweep on a timer.
func (b *Broker) Sweep(ctx context.Context) { b.expire(ctx) }

// Act is for a signed-in person doing something themselves, outside any task:
// uploading a document, changing who has access. Only verbs listed in
// Config.PersonActions are accepted. The calling application must have
// authenticated the person. Models never come through here.
func (b *Broker) Act(ctx context.Context, who, toolName, verb string, args map[string]any) Outcome {
	base := journal.Entry{Actor: journal.Person, Who: who, Tool: toolName, Verb: verb}
	if who == "" {
		return b.refuse(ctx, base, "a direct action must come from a named person")
	}
	if !b.person[Direct{toolName, verb}] {
		return b.refuse(ctx, base, fmt.Sprintf("people don't %s via %s directly", verb, toolName))
	}
	return b.direct(ctx, base, toolName, verb, args, false)
}

// System is for the few things the system does on its own, such as flagging
// a suspicious message. Only verbs listed in Config.SystemActions are
// accepted, and none of them may send anything outside the office.
func (b *Broker) System(ctx context.Context, toolName, verb string, args map[string]any, reason string) Outcome {
	base := journal.Entry{Actor: journal.System, Tool: toolName, Verb: verb}
	if !b.system[Direct{toolName, verb}] {
		return b.refuse(ctx, base, fmt.Sprintf("the system may not %s via %s", verb, toolName))
	}
	out := b.direct(ctx, base, toolName, verb, args, true)
	if out.OK() && reason != "" {
		out.Reason += ": " + reason
	}
	return out
}

func (b *Broker) direct(ctx context.Context, base journal.Entry, toolName, verb string, args map[string]any, noSend bool) Outcome {
	tool := b.tools[toolName]
	if tool == nil {
		return b.refuse(ctx, base, fmt.Sprintf("there is no tool called %s", toolName))
	}
	values, labels, err := label.Resolve(args, b.handles, "")
	if err != nil {
		return b.refuse(ctx, base, err.Error())
	}
	action, err := tool.Describe(verb, values)
	if err != nil {
		return b.refuseArgs(ctx, base, labels, err)
	}
	if err := token.ValidResource(action.Resource); err != nil {
		return b.refuseArgs(ctx, base, labels, err)
	}
	base.Resource, base.Effect, base.Also = action.Resource, string(action.Effect), touches(action.Also)
	base.Args, base.Labels, base.Payload = journal.Loggable(values, labels, action.Payload), labels, action.Payload
	if !action.Effect.Valid() {
		return b.refuse(ctx, base, fmt.Sprintf("the tool did not say what %s does, so it is refused", verb))
	}
	if noSend && action.Effect == policy.Send {
		return b.refuse(ctx, base, "the system never sends anything outside the office on its own")
	}
	return b.run(ctx, base, tool, action, values, nil, "")
}
