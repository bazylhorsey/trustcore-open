// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

package broker

import (
	"context"

	"github.com/bazylhorsey/trustcore-open/label"
	"github.com/bazylhorsey/trustcore-open/policy"
	"github.com/bazylhorsey/trustcore-open/receipt"
)

// Access names one thing an action touches.
type Access struct {
	Resource string
	Verb     string
}

// Direct names a tool verb that may be used outside a task, either by a
// signed-in person acting themselves or by the system.
type Direct struct {
	Tool string `json:"tool"`
	Verb string `json:"verb"`
}

// Field is one line of a preview.
type Field struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

// Preview is what a person is shown before they approve an action. The tool
// draws it from the exact values that will run. No model writes any of it.
//
// The title is written to the activity log, so it should name the action and
// where it goes, and must not quote content. The fields are shown to the
// person and are not copied to the log; the log keeps a digest of them.
type Preview struct {
	Title      string  `json:"title"`
	Fields     []Field `json:"fields,omitempty"`
	Reversible bool    `json:"reversible"`
}

// Action is a tool's description of one call, before it runs.
type Action struct {
	// Resource is what the call acts on, as kind:path, for example
	// "files:/Notes/acme.md". Grants are matched against it.
	Resource string

	// Effect says whether the call only reads, changes something inside the
	// office, or sends something outside it.
	Effect policy.Effect

	// Also lists other things the call touches implicitly. Attaching a file to
	// an email is also a read of that file. Each needs its own grant.
	Also []Access

	// Payload names the arguments that carry content rather than a
	// destination (a subject, a body). For a Send, any other argument that
	// came from untrusted content gets the call refused.
	Payload []string

	// Ask, when not empty, says this call must always wait for a person, and why.
	Ask string

	// Preview is shown to the person who is asked.
	Preview Preview
}

// Result is what a tool returns after running.
type Result struct {
	// Output holds safe, structured values an agent may see: ids, counts, flags.
	Output map[string]any

	// Untrusted holds content (text of a message, a file body). The broker
	// keeps it behind handles; agents only ever get the handle ids.
	Untrusted map[string]any

	// Senders names the keys of Untrusted that are the sender address of a
	// message. Replying to a sender is allowed with a person's approval.
	Senders []string

	// Sensitivity applies to everything in Untrusted. Default: normal.
	Sensitivity string

	// Summary is one line for the activity log. It must not quote content.
	Summary string

	// Sources and Outputs name what was read and what was produced, by
	// digest. They end up on the task's receipt.
	Sources []receipt.Source
	Outputs []receipt.Source
}

// ContentError is an error whose text came from outside the box's own
// software: what another system answered, what a connector printed. A person
// is shown it. The log keeps a digest of it and not the text.
type ContentError string

func (e ContentError) Error() string { return string(e) }

// Tool is something agents can act through: mail, files, a document store.
// Tools are ordinary reviewed code. They are the only place where actions
// actually happen, and the broker is the only caller.
type Tool interface {
	// Name is the tool's name, as agents refer to it.
	Name() string

	// Describe says what a call would touch. It must return an error for a
	// verb it does not know or arguments it cannot use. It must not act.
	Describe(verb string, args map[string]any) (Action, error)

	// Execute performs the call. The broker calls it only after every check
	// has passed and the decision has been written to the log.
	Execute(ctx context.Context, verb string, args map[string]any) (Result, error)
}

// Status is how a call ended.
type Status string

// Call statuses.
const (
	Executed Status = "executed" // it ran
	Pending  Status = "pending"  // it is waiting for a person
	Denied   Status = "denied"   // it was refused
	Declined Status = "declined" // a person said no
	Failed   Status = "failed"   // it was allowed but could not be completed
)

// Outcome is the broker's answer to a call.
type Outcome struct {
	Status Status

	// Reason is for people. It may describe content, so never give it to a planner.
	Reason string

	// Output is for agents. Untrusted values appear only as handles.
	Output map[string]any

	// Entry is the index of the last log record written for this call.
	Entry uint64

	// Approval is the id to approve or decline, when Status is Pending.
	Approval string
}

// OK reports whether the action ran.
func (o Outcome) OK() bool { return o.Status == Executed }

// ForAgent is the only part of an outcome that may be shown to a planner.
func (o Outcome) ForAgent() map[string]any {
	out := map[string]any{"status": string(o.Status)}
	if o.Output != nil {
		out["output"] = o.Output
	}
	if o.Approval != "" {
		out["approval"] = o.Approval
	}
	return out
}

// Approval is an action waiting for a person, as shown in an approval screen.
type Approval struct {
	ID       string
	Task     string
	Actor    string
	Tool     string
	Verb     string
	Resource string
	Effect   policy.Effect
	Preview  Preview
	Reason   string                 // why it is asking
	Labels   map[string]label.Label // where each argument came from
	Entry    uint64                 // the needs_approval record in the log
	Asked    string                 // when, as written in that record
}
