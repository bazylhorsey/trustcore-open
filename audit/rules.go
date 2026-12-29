// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"iter"
	"sort"
	"time"

	"github.com/bazylhorsey/trustcore-open/journal"
	"github.com/bazylhorsey/trustcore-open/label"
	"github.com/bazylhorsey/trustcore-open/policy"
	"github.com/bazylhorsey/trustcore-open/receipt"
	"github.com/bazylhorsey/trustcore-open/token"
)

// Finding is one thing the replay noticed.
type Finding struct {
	Index int64  // the record it is about
	Rule  string // short name of the rule
	What  string // what was found, in plain words
}

func (f Finding) String() string { return fmt.Sprintf("record %d: %s: %s", f.Index, f.Rule, f.What) }

// Report is the result of replaying a log.
type Report struct {
	Origin string
	Size   int64  // records the checkpoint commits to (set by Log.Check)
	Root   string // Merkle root, base64 (set by Log.Check)

	Records   int64 // records read
	Activity  int   // activity records
	Receipts  int   // receipt statements
	Other     int   // records of a type this version does not know
	Decisions map[string]int

	Tasks       int // tasks started
	TasksEnded  int
	Resumed     int // times a task was picked up after a restart
	Sent        int // actions that sent something outside the office
	Approvals   int // approvals by a named person
	Refused     int // actions refused
	FirstRecord string
	LastRecord  string

	// Problems are violations of a rule the broker is supposed to enforce.
	// A healthy log has none.
	Problems []Finding
	// Warnings are things worth a look that do not break a rule.
	Warnings []Finding
}

// OK reports whether the replay found no problems.
func (r *Report) OK() bool { return len(r.Problems) == 0 }

// Rule names, as they appear in findings.
const (
	RuleFormat    = "readable record"
	RuleGrant     = "an action runs only inside a grant"
	RuleRefs      = "every outcome answers an earlier record"
	RuleApproval  = "a named person approves every send"
	RuleShown     = "what ran is what was shown"
	RuleLifetime  = "nothing happens outside a task's lifetime"
	RuleRouting   = "content never chooses a destination"
	RuleContent   = "the log does not copy content"
	RuleReceipt   = "a receipt matches its task's records"
	RulePerson    = "decisions by people carry a name"
	RuleRestart   = "a restart ends all access"
	RuleClock     = "time moves forward"
	RuleUnknown   = "unknown record type"
	RuleUnsettled = "unfinished business"
)

type call struct {
	entry   journal.Entry
	settled bool  // an approval was decided, an approved request was run, or an allowed action finished
	via     int64 // for an approved record: the needs_approval it answers
}

type taskState struct {
	started   int64
	epoch     int // which "started" record it began under
	ended     int64
	who       string
	leaves    []leaf
	approvals map[int64]approval // approved record -> who approved, when and what
	receipt   bool
	scopes    []token.Scope // what the approved plan grants
	granted   bool          // the plan's grant could be read
	expires   time.Time     // when the grant runs out
	limited   bool          // the plan says so in a form that can be read
}

// resumed is a task a "started" record says it picks up, and which of its
// waiting requests can still be answered.
type resumed struct {
	Task    string  `json:"task"`
	Waiting []int64 `json:"waiting"`
}

// late is how long after a grant has run out an action may still be recorded
// as allowed: the broker checks the time first and writes the record next.
const late = time.Minute

// act is a tool verb that may be used outside a task.
type act struct {
	Tool string `json:"tool"`
	Verb string `json:"verb"`
}

// recode reads a part of a record's detail as a typed value. It returns the
// whole value or, if any of it cannot be read, nothing.
func recode[T any](from any) (T, bool) {
	var into, none T
	if from == nil {
		return none, false
	}
	raw, err := json.Marshal(from)
	if err != nil || jsonv2.Unmarshal(raw, &into, jsonv2.RejectUnknownMembers(true)) != nil {
		return none, false
	}
	return into, true
}

type leaf struct {
	index int64
	hash  [32]byte
}

type approval struct {
	who    string
	time   string
	action string
}

func sameCall(a, b journal.Entry) bool {
	return a.Task == b.Task && a.Tool == b.Tool && a.Verb == b.Verb && a.Resource == b.Resource
}

// stamp reads a time written the way the log writes every time.
func stamp(s string) (time.Time, bool) {
	t, err := time.Parse(journal.TimeFormat, s)
	return t, err == nil && t.Year() > 0 && journal.Stamp(t) == s
}

// canon is a text that two values share only if they are the same. A list or
// a set with nothing in it is the same as none.
func canon[T []string | []journal.Touch | map[string]any | map[string]label.Label](v T) string {
	if len(v) == 0 {
		return ""
	}
	raw, _ := json.Marshal(v)
	return string(raw)
}

// shownAs reports whether an action is the one a person was shown.
func shownAs(shown, e journal.Entry) bool {
	return canon(e.Args) == canon(shown.Args) && canon(e.Labels) == canon(shown.Labels) && canon(e.Also) == canon(shown.Also) &&
		canon(e.Payload) == canon(shown.Payload) && e.Effect == shown.Effect
}

// Replay walks records in log order and checks them against the rules. It
// trusts nothing about how the records were produced; whoever calls it is
// responsible for having checked them against a signed checkpoint, which
// Log.Check does.
func Replay(origin string, records iter.Seq2[int64, []byte]) *Report {
	rep := &Report{Origin: origin, Decisions: map[string]int{}}
	problem := func(i int64, rule, format string, a ...any) {
		rep.Problems = append(rep.Problems, Finding{i, rule, fmt.Sprintf(format, a...)})
	}
	warn := func(i int64, rule, format string, a ...any) {
		rep.Warnings = append(rep.Warnings, Finding{i, rule, fmt.Sprintf(format, a...)})
	}

	calls := map[int64]*call{} // needs_approval, approved and allowed records still open to an answer
	tasks := map[string]*taskState{}
	epoch := 0
	lastTime := ""
	rules := policy.Default()
	routing := rules.RoutingArgs
	// What the broker said, when it last started, that people and the system
	// may do outside a task.
	direct := map[string]map[act]bool{}

	for i, raw := range records {
		rep.Records++
		switch journal.TypeOf(raw) {
		case journal.EntryType:
		case receipt.StatementType:
			rep.Receipts++
			checkReceipt(rep, origin, i, raw, tasks, problem)
			continue
		default:
			rep.Other++
			var fields map[string]any
			if err := journal.Unmarshal(raw, &fields); err != nil || fields == nil {
				problem(i, RuleFormat, "it is not a JSON object that every reader reads the same way")
				continue
			}
			warn(i, RuleUnknown, "a record of a type this version does not know was skipped")
			continue
		}
		e, err := journal.Decode(raw)
		if err != nil {
			problem(i, RuleFormat, "%v", err)
			continue
		}
		rep.Activity++
		rep.Decisions[e.Decision]++
		if rep.FirstRecord == "" {
			rep.FirstRecord = e.Time
		}
		rep.LastRecord = e.Time
		now, timed := stamp(e.Time)
		if !timed {
			problem(i, RuleFormat, "its time is %q, which is not a time as the log writes them", e.Time)
		} else {
			if e.Time < lastTime {
				warn(i, RuleClock, "its time (%s) is earlier than the record before it (%s)", e.Time, lastTime)
			}
			lastTime = e.Time
		}

		checkContent(i, e, problem)

		var t *taskState
		if e.Task != "" {
			t = tasks[e.Task]
			if t != nil {
				t.leaves = append(t.leaves, leaf{i, journal.LeafHash(raw)})
			}
		}
		// live reports whether the record's task is running under the current start of the broker.
		live := func() bool {
			if e.Task == "" {
				return true // direct actions by a person or the system belong to no task
			}
			switch {
			case t == nil:
				problem(i, RuleLifetime, "it belongs to task %s, which was never started", e.Task)
			case t.ended >= 0:
				problem(i, RuleLifetime, "it belongs to task %s, whose access ended at record %d", e.Task, t.ended)
			case t.epoch != epoch:
				problem(i, RuleRestart, "task %s was started before the broker last restarted", e.Task)
			default:
				return true
			}
			return false
		}
		// answer finds the open record this one refers to.
		answer := func(want string) *call {
			if e.Ref == nil {
				problem(i, RuleRefs, "a %s record must refer to a %s record", e.Decision, want)
				return nil
			}
			c := calls[int64(*e.Ref)]
			switch {
			case int64(*e.Ref) >= i:
				problem(i, RuleRefs, "it refers to record %d, which is not earlier", *e.Ref)
			case c == nil || c.entry.Decision != want:
				problem(i, RuleRefs, "it refers to record %d, which is not an open %s record", *e.Ref, want)
			case c.settled:
				problem(i, RuleRefs, "record %d was already answered", *e.Ref)
			case !sameCall(c.entry, e):
				problem(i, RuleRefs, "it does not describe the same action as record %d", *e.Ref)
			default:
				c.settled = true
				return c
			}
			return nil
		}

		switch e.Decision {
		case journal.Started:
			epoch++
			direct = map[string]map[act]bool{journal.Person: {}, journal.System: {}}
			lists, _ := recode[map[string][]act](e.Detail["direct"])
			for who, acts := range lists {
				if direct[who] == nil {
					continue
				}
				for _, a := range acts {
					direct[who][a] = true
				}
			}
			// Whatever was open before a restart is void, except for tasks
			// this record says the broker picked up, and requests of theirs
			// that it says are still waiting.
			waiting := map[int64]bool{}
			list, readable := recode[[]resumed](e.Detail["resumed"])
			if e.Detail["resumed"] != nil && !readable {
				problem(i, RuleFormat, "it does not say, in a form that can be checked, which tasks it picks up")
			}
			for _, r := range list {
				t := tasks[r.Task]
				switch {
				case t == nil:
					problem(i, RuleRestart, "it picks up task %s, which was never started", r.Task)
					continue
				case t.ended >= 0:
					problem(i, RuleRestart, "it picks up task %s, whose access ended at record %d", r.Task, t.ended)
					continue
				case t.epoch != epoch-1:
					problem(i, RuleRestart, "it picks up task %s, which had already ended with an earlier restart", r.Task)
					continue
				}
				t.epoch = epoch
				rep.Resumed++
				for _, idx := range r.Waiting {
					if c := calls[idx]; c == nil || c.settled || c.entry.Decision != journal.NeedsApproval || c.entry.Task != r.Task {
						problem(i, RuleRestart, "it says record %d is still waiting for a person, which it was not", idx)
					} else {
						waiting[idx] = true
					}
				}
			}
			// An action that was allowed but has no outcome may have been cut
			// off mid-way.
			var cut []int64
			for idx, c := range calls {
				if waiting[idx] {
					continue
				}
				if !c.settled && c.entry.Decision == journal.Allowed {
					cut = append(cut, idx)
				}
				delete(calls, idx)
			}
			sort.Slice(cut, func(a, b int) bool { return cut[a] < cut[b] })
			for _, idx := range cut {
				warn(idx, RuleUnsettled, "an action was allowed but no outcome was recorded before the broker restarted at record %d", i)
			}

		case journal.PlanApproved:
			rep.Tasks++
			if e.Who == "" {
				problem(i, RulePerson, "a plan was approved without a named person")
			}
			if e.Task == "" || tasks[e.Task] != nil {
				problem(i, RuleLifetime, "task id %q is empty or already used", e.Task)
				break
			}
			t = &taskState{started: i, epoch: epoch, ended: -1, who: e.Who,
				leaves: []leaf{{i, journal.LeafHash(raw)}}, approvals: map[int64]approval{}}
			tasks[e.Task] = t
			t.scopes, _ = recode[[]token.Scope](e.Detail["scopes"])
			if t.granted = len(t.scopes) > 0; !t.granted {
				problem(i, RuleGrant, "the plan does not say, in a form that can be checked, what it grants")
			}
			expires, _ := e.Detail["expires"].(string)
			if t.expires, t.limited = stamp(expires); !t.limited {
				problem(i, RuleGrant, "the plan does not say, in a form that can be checked, when its grant runs out")
			}

		case journal.AccessEnded:
			if t == nil {
				problem(i, RuleLifetime, "access ended for task %s, which was never started", e.Task)
			} else if t.ended >= 0 {
				problem(i, RuleLifetime, "access for task %s ended twice", e.Task)
			} else {
				t.ended = i
				rep.TasksEnded++
			}
			// Requests of this task that nobody decided are cancelled.
			for idx, c := range calls {
				if c.entry.Task == e.Task && c.entry.Decision == journal.NeedsApproval && !c.settled {
					delete(calls, idx)
				}
			}

		case journal.Denied:
			rep.Refused++

		case journal.Delegated, journal.Note:
			live()

		case journal.NeedsApproval:
			// Only a task's actions wait for approval. A person acting
			// directly is their own approval, and the system never asks.
			if t == nil {
				problem(i, RuleLifetime, "a request for approval belongs to no running task")
			} else if live() {
				calls[i] = &call{entry: e}
			}

		case journal.Approved, journal.Declined:
			if e.Who == "" || e.Actor != journal.Person {
				problem(i, RulePerson, "a decision was recorded without a named person")
			}
			c := answer(journal.NeedsApproval)
			if e.Decision == journal.Approved {
				rep.Approvals++
				if t != nil && live() && c != nil {
					t.approvals[i] = approval{who: e.Who, time: e.Time, action: e.Verb + " " + e.Resource}
					calls[i] = &call{entry: e, via: int64(*e.Ref)}
					if !shownAs(c.entry, e) {
						problem(i, RuleShown, "what was approved differs from what the person was shown at record %d", *e.Ref)
					}
				}
			}

		case journal.Allowed:
			ok := live()
			var approved *call
			if e.Ref != nil {
				approved = answer(journal.Approved)
				if approved != nil {
					shown := calls[approved.via]
					if shown != nil && !shownAs(shown.entry, e) {
						problem(i, RuleShown, "what ran differs from what the person was shown at record %d", approved.via)
					}
				}
			}
			if e.Effect == string(policy.Send) {
				switch {
				case e.Actor == journal.System:
					problem(i, RuleApproval, "the system sent something outside the office on its own")
				case e.Actor == journal.Person && e.Task == "":
					// A named person acting directly is their own approval.
					if e.Who == "" {
						problem(i, RulePerson, "a direct action was recorded without a named person")
					}
				case approved == nil:
					problem(i, RuleApproval, "%s %s sends outside the office but no approval is on record", e.Verb, e.Resource)
				}
			}
			if !policy.Effect(e.Effect).Valid() {
				problem(i, RuleFormat, "an action was allowed without a known effect (%q)", e.Effect)
			}
			checkRouting(i, e, routing, approved != nil, problem)
			switch {
			case e.Task != "":
				if ok && timed && t.limited && now.After(t.expires.Add(late)) {
					problem(i, RuleLifetime, "it was allowed after the grant of task %s had run out", e.Task)
				}
				if ok && t.granted {
					checkGrant(i, e, t.scopes, rules, approved != nil, problem, warn)
				}
			case e.Actor != journal.Person && e.Actor != journal.System:
				problem(i, RuleGrant, "an agent acted outside any task")
			case !direct[e.Actor][act{e.Tool, e.Verb}]:
				problem(i, RuleGrant, "%s via %s is not on the list of things the %s may do outside a task", e.Verb, e.Tool, e.Actor)
			}
			if ok {
				calls[i] = &call{entry: e}
			}

		case journal.Executed, journal.Failed:
			c := answer(journal.Allowed)
			if c != nil && e.Decision == journal.Executed && c.entry.Effect == string(policy.Send) {
				rep.Sent++
			}
			if t != nil && t.ended >= 0 {
				warn(i, RuleLifetime, "an action of task %s finished after its access ended", e.Task)
			}

		default:
			warn(i, RuleUnknown, "unknown decision %q", e.Decision)
		}
	}

	// What is left over.
	var open []int64
	for idx, c := range calls {
		if !c.settled && c.entry.Decision != journal.NeedsApproval {
			open = append(open, idx)
		}
	}
	sort.Slice(open, func(a, b int) bool { return open[a] < open[b] })
	for _, idx := range open {
		if calls[idx].entry.Decision == journal.Approved {
			warn(idx, RuleUnsettled, "an action was approved but there is no record of it running")
		} else {
			warn(idx, RuleUnsettled, "an action was allowed but no outcome is on record; it may still be running, or it was cut off")
		}
	}
	var ids []string
	for id, t := range tasks {
		if t.ended >= 0 && !t.receipt {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	for _, id := range ids {
		warn(tasks[id].ended, RuleUnsettled, "task %s ended but has no receipt in the log", id)
	}
	sort.SliceStable(rep.Problems, func(a, b int) bool { return rep.Problems[a].Index < rep.Problems[b].Index })
	sort.SliceStable(rep.Warnings, func(a, b int) bool { return rep.Warnings[a].Index < rep.Warnings[b].Index })
	return rep
}

// checkRouting re-applies the taint rule to an allowed action.
func checkRouting(i int64, e journal.Entry, routing []string, approved bool, problem func(int64, string, string, ...any)) {
	in := func(list []string, s string) bool {
		for _, x := range list {
			if x == s {
				return true
			}
		}
		return false
	}
	names := make([]string, 0, len(e.Labels))
	for name := range e.Labels {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		l := e.Labels[name]
		if !l.IsUntrusted() {
			continue
		}
		if !in(routing, name) && !(e.Effect == string(policy.Send) && !in(e.Payload, name)) {
			continue
		}
		if l.Kind == "sender" {
			if !approved {
				problem(i, RuleRouting, "'%s' is a message's sender, which needs a person's approval", name)
			}
			continue
		}
		problem(i, RuleRouting, "'%s' came from untrusted content (%s) and decided where something went", name, l.Source)
	}
}

// nothing holds the digests of the values that count as "no value given".
var nothing = func() map[any]bool {
	out := map[any]bool{}
	for _, v := range []any{"", nil, []any{}, map[string]any{}} {
		out[journal.Commitment(v)["$digest"]] = true
	}
	return out
}()

// checkGrant re-applies the first rule to an allowed action of a task: some
// part of the approved plan must cover it. A part covers an action if it
// names the verb, covers the resource, has its fixed arguments satisfied, and
// leaves no destination the action uses open (a plan that fixes one
// destination fixes all of them). If every part that covers the action asks
// a person first, an approval must be on record. Whatever else the action
// touches needs cover of its own.
//
// The check runs against the plan as approved. An action taken under a
// narrower grant made for a sub-agent is inside the plan too, so it passes.
func checkGrant(i int64, e journal.Entry, scopes []token.Scope, rules policy.Rules, approved bool,
	problem, warn func(int64, string, string, ...any)) {
	// The arguments as far as the log shows them. A value the log holds only
	// by digest is unknown here, unless it is the digest of no value at all.
	whole := journal.IsCommitment(map[string]any(e.Args))
	args := map[string]any{}
	if !whole {
		for name, v := range e.Args {
			if m, ok := v.(map[string]any); ok && journal.IsCommitment(v) && nothing[m["$digest"]] {
				continue
			}
			args[name] = v
		}
	}

	var sure, unsure []*token.Scope // parts of the plan that cover the action; unsure if a limit could not be checked
	var hidden, open []string
	for n := range scopes {
		s := &scopes[n]
		if !slicesContain(s.Verbs, e.Verb) || !token.Covers(s.Resource, e.Resource) {
			continue
		}
		holds, unknown := true, []string(nil)
		for name, allowed := range s.Constraints {
			v := args[name]
			switch {
			case whole:
				unknown = append(unknown, name)
			case journal.IsCommitment(v):
				// A single fixed value can still be recognized by its digest.
				match := false
				for _, a := range allowed {
					match = match || journal.Commitment(a)["$digest"] == v.(map[string]any)["$digest"]
				}
				if !match {
					unknown = append(unknown, name)
				}
			default:
				one := token.Scope{Resource: s.Resource, Verbs: s.Verbs, Constraints: map[string][]string{name: allowed}}
				holds = holds && one.Check(e.Resource, e.Verb, map[string]any{name: v}) == nil
			}
		}
		if !holds {
			continue
		}
		if left := rules.Unfixed(s, args); len(left) > 0 {
			if open == nil {
				open = left
			}
			continue
		}
		if len(unknown) == 0 {
			sure = append(sure, s)
		} else {
			unsure = append(unsure, s)
			hidden = append(hidden, unknown...)
		}
	}

	covering := sure
	if len(covering) == 0 {
		covering = unsure
	}
	switch {
	case len(covering) > 0:
	case len(open) > 0:
		problem(i, RuleGrant, "the plan fixes where this may go, and '%s' is not part of it", open[0])
	default:
		problem(i, RuleGrant, "nothing in the approved plan covers %s %s with these arguments", e.Verb, e.Resource)
	}
	if len(sure) == 0 && len(unsure) > 0 {
		sort.Strings(hidden)
		warn(i, RuleGrant, "the plan limits '%s', and the log holds only a digest of it, so that limit could not be checked", hidden[0])
	}
	if len(covering) > 0 && !approved {
		asks := true
		for _, s := range covering {
			asks = asks && s.Approval
		}
		if asks {
			problem(i, RuleGrant, "the plan says %s %s asks a person first, but no approval is on record", e.Verb, e.Resource)
		}
	}

	for _, also := range e.Also {
		covered := false
		for _, s := range scopes {
			covered = covered || (len(s.Constraints) == 0 && slicesContain(s.Verbs, also.Verb) && token.Covers(s.Resource, also.Resource))
		}
		if !covered {
			problem(i, RuleGrant, "it also needs to %s %s, which nothing in the approved plan covers", also.Verb, also.Resource)
		}
	}
}

func slicesContain(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// checkContent makes sure the log holds a digest, not a copy, wherever an
// argument carried content: anything the tool declared as payload, anything
// labelled as coming from content, and anything private.
func checkContent(i int64, e journal.Entry, problem func(int64, string, string, ...any)) {
	names := make([]string, 0, len(e.Args))
	for name := range e.Args {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		carries := false
		for _, p := range e.Payload {
			carries = carries || p == name
		}
		if l, ok := e.Labels[name]; ok && journal.Hidden(l) {
			carries = true
		}
		if carries && !journal.IsCommitment(e.Args[name]) {
			problem(i, RuleContent, "'%s' carries content and was copied into the log instead of being committed to by digest", name)
		}
	}
}

func checkReceipt(rep *Report, origin string, i int64, raw []byte, tasks map[string]*taskState,
	problem func(int64, string, string, ...any)) {
	var st receipt.Statement
	if err := journal.Unmarshal(raw, &st); err != nil {
		problem(i, RuleFormat, "unreadable receipt: %v", err)
		return
	}
	if _, ok := stamp(st.Time); !ok {
		problem(i, RuleFormat, "its time is %q, which is not a time as the log writes them", st.Time)
	}
	t := tasks[st.Task]
	switch {
	case t == nil:
		problem(i, RuleReceipt, "it is for task %s, which is not in the log", st.Task)
		return
	case t.receipt:
		problem(i, RuleReceipt, "task %s already has a receipt", st.Task)
		return
	case t.ended < 0:
		problem(i, RuleReceipt, "task %s has a receipt but its access never ended", st.Task)
	}
	t.receipt = true
	if origin != "" && st.Log != origin {
		problem(i, RuleReceipt, "it names log %q, but this log is %q", st.Log, origin)
	}
	if st.Who != t.who {
		problem(i, RuleReceipt, "it says the task ran for %q, the log says %q", st.Who, t.who)
	}
	var roll receipt.Roll
	for _, l := range t.leaves {
		if uint64(l.index) <= st.Entries.Last {
			roll.Add(uint64(l.index), l.hash)
		}
	}
	if got := roll.Entries(); got != st.Entries {
		problem(i, RuleReceipt, "it commits to %d records (%d to %d), but the log has %d for that task in that range, or their contents differ",
			st.Entries.Count, st.Entries.First, st.Entries.Last, got.Count)
	}
	if t.ended >= 0 && uint64(t.ended) > st.Entries.Last {
		problem(i, RuleReceipt, "it stops at record %d, but the task's access ended at record %d", st.Entries.Last, t.ended)
	}
	listed := map[uint64]bool{}
	for _, a := range st.Approvals {
		seen, ok := t.approvals[int64(a.Entry)]
		switch {
		case listed[a.Entry]:
			problem(i, RuleReceipt, "it lists the approval at record %d twice", a.Entry)
		case !ok:
			problem(i, RuleReceipt, "it lists an approval at record %d, which is not an approval of that task", a.Entry)
		case seen.who != a.By:
			problem(i, RuleReceipt, "it says %q approved at record %d, the log says %q", a.By, a.Entry, seen.who)
		case seen.action != a.Action:
			problem(i, RuleReceipt, "it says record %d approved %q, the log says %q", a.Entry, a.Action, seen.action)
		case seen.time != a.Time:
			problem(i, RuleReceipt, "it gives the approval at record %d a different time than the log does", a.Entry)
		}
		listed[a.Entry] = true
	}
	if len(st.Approvals) < len(t.approvals) && len(st.Approvals) < 300 {
		problem(i, RuleReceipt, "it lists %d approvals, the log has %d for that task", len(st.Approvals), len(t.approvals))
	}
	t.leaves = nil // no longer needed
}
