# Architecture

How the pieces fit, how one call moves through the broker, and what you have
to get right when you build on this.

For what all of it is meant to guarantee, read [threat-model.md](threat-model.md)
first.

## The parts

**The broker** is a reference monitor: one piece of code that every action
passes through, small enough to read in a sitting. It holds no model and makes
no judgment a model could influence. `broker.Broker` is safe for concurrent
use.

**Tools** are how anything actually happens: mail, files, a calendar, a
document store. They are ordinary reviewed code. The broker is their only
caller. A **connector** is a tool whose work is done by a separate program in
a sandbox, so the program does not have to be trusted. See
[connectors.md](connectors.md).

**Two kinds of agent** sit on the other side of the broker:

- A **planner** decides what to do. It is given the person's request, the
  token for the task, and the outcomes of its calls. It never sees content.
- A **reader** looks at content. It is given the text of one message or
  document, and returns a report in a fixed form. It holds no token and can
  call nothing.

Neither is in this repository. They are models, driven by an application that
you write. This repository is everything they have to go through.

**The activity log** records each decision before it takes effect, and the
**verifier** checks the log from outside.

## One task, start to finish

```go
// A person approves a plan. That starts a task and yields its token.
taskID, tok, err := b.StartTask(ctx, broker.Plan{
    Who:     "dana",
    Request: "Go through my inbox and reply where needed.",
    Summary: "Read the inbox, draft replies, send them after Dana approves each one",
    Scopes: []token.Scope{
        token.NewScope("mail:inbox", []string{"list", "read"}, false, nil),
        token.NewScope("mail:send", []string{"send"}, false, nil),
    },
})

// Agents act only through Call.
out := b.Call(ctx, tok, journal.Planner, "mail", "send", map[string]any{
    "to": "lena@parkconsulting.example", "subject": "Tuesday", "body": "Tuesday at 10 works.",
})
// out.Status is broker.Pending: every send waits for a person.

// Your application shows b.Pending(taskID) to the person, and reports the answer.
out = b.Approve(ctx, out.Approval, "dana") // or b.Decline(...)

// Ending the task revokes its access and writes its receipt statement.
index, err := b.EndTask(ctx, taskID, "")
rc, err := store.Receipt(ctx, index) // store is the logstore.Store
```

`examples/demo` is this, with a story around it.

The plan's scopes go into the log as data, in the `plan_approved` record.
That is what lets the verifier check every later action of the task against
the plan a person approved, without asking the broker anything.

## One call, step by step

`Broker.Call(ctx, token, actor, tool, verb, args)` does the following, in this
order. A failure at any step writes a `denied` record and stops.

1. **End what has expired.** Tasks whose grants ran out are ended first, so
   each gets its `access_ended` record and its receipt.
2. **Check the token.** Genuine, unexpired, not revoked, and neither is any
   token it was derived from.
3. **Find the tool.** There is a fixed list. A name that is not on it is
   refused.
4. **Open the handles.** Any argument may be a sealed handle, or contain some.
   The broker opens them, for this task only, and works out a label for every
   argument. A handle from another task does not open.
5. **Ask the tool what the call would do.** `Tool.Describe` returns the
   resource the call acts on, its effect (read, write or send), anything else
   it touches, which arguments carry content, and a preview. It must not act.
6. **Check the resource name.** Malformed names, and names with `.` or `..`
   in them, are refused here, whatever the tool thought of them.
7. **Match the grant.** The token must have a scope covering this verb on this
   resource, with any fixed arguments satisfied. When more than one part of
   the plan covers the call, it is judged under one that leaves no destination
   open, so the order a plan was written in changes nothing. Everything the
   call touches implicitly must be covered too, by a part of the plan that
   fixes no arguments.
8. **Apply the rules.** `policy.Default()`, then any additional rules the
   broker was configured with, such as an [office's own](office-rules.md),
   which can only tighten. The answer is run, ask a person, or refuse.
9. If the answer is **ask**: write `needs_approval`, keep the exact values,
   and return `Pending`. Nothing has happened yet.
10. If the answer is **run**: write `allowed`. Only once that record is in the
    log does `Tool.Execute` run. Then write `executed` or `failed`.

When a person approves a pending action, the broker checks that the task is
still alive and that no rule refuses the action by now, writes `approved`, and continues from step 10 with the values it
stored at step 9. The arguments are not looked at again and cannot be changed.

The log therefore reads like this for a send:

```
needs_approval  (what was asked, with labels and the preview's title)
approved        (who said yes; refers to the needs_approval record)
allowed         (refers to the approved record)
executed        (refers to the allowed record)
```

and like this for an action that needs no approval:

```
allowed
executed
```

A record that refers to another carries its index in `ref`. The verifier
follows those references. A send whose `allowed` record does not lead back to
an approval by a named person is reported as a broken rule.

To read a real one, run the demo and then
`trustcore-verify records demo-out/log --key demo-out/box.pub`.
[activity-log.md](activity-log.md) describes every field.

## Sub-agents

A planner can hand part of its task to another agent, with a narrower token:

```go
child, err := b.Delegate(ctx, tok, journal.Planner, []token.Scope{
    token.NewScope("files:/Notes", []string{"read"}, false, nil),
}, 10*time.Minute)
```

The new token belongs to the same task and ends when its parent does, or
sooner. Every scope it asks for must sit inside one the presented token
already has: the same resource or one beneath it, no verb the parent lacks,
and "ask first" kept wherever the parent has it.

Fixed arguments follow one more rule. Where the parent fixed nothing, the
child may fix what it likes. Where the parent fixed some, the child must fix
the same ones, to the same values or fewer. It may not fix a new argument next
to them. A plan that says who an email may go to has closed every other
destination, and a child that "fixed" a cc of its own choosing would be
opening one again.

A request for more is refused and logged as `denied`. A delegation that is
made is logged as `delegated`, with the scopes the new token carries.

## Labels and handles

A tool returns two kinds of output. `Result.Output` holds safe, structured
values an agent may see: ids, counts, flags. `Result.Untrusted` holds content.
The broker stores each untrusted value, labels it with where it came from
(`mail:inbox/m2#body`), and gives the agent a handle in its place:

```json
{"status": "executed", "output": {"id": "m2", "handles": {"body": {"handle": "h_1b1e30adef38fb03"}}}}
```

A planner passes the handle where it wants the value to go:

```json
{"to": "lena@parkconsulting.example", "body": {"handle": "h_1b1e30adef38fb03"}}
```

The broker opens it and the label comes along, so the rules can tell that the
body came from an email while the address was typed into the plan.

A few properties worth knowing:

- Handle ids are random. A handle belongs to one task and is forgotten when
  the task ends.
- A list or object with one untrusted part is untrusted as a whole.
- A sender's address (`Result.Senders`) keeps a label of its own kind. It is
  still untrusted, but using it as a destination asks a person instead of
  being refused.
- `Outcome.Reason` is for people and may describe content. Give a planner only
  `Outcome.ForAgent()`.

## The reader boundary

Your application reads content on the reader's behalf (a `Call` with
`journal.Reader` as the actor), gives the reader model the text behind the
handle, and gets back whatever the model says. Before any of that reaches the
planner, force it through a `quarantine.Schema`:

```go
var triage = quarantine.Schema{
    {Name: "category", Kind: quarantine.Enum, Values: []string{"other", "client", "newsletter", "invoice"}},
    {Name: "needs_reply", Kind: quarantine.Bool},
    {Name: "summary", Kind: quarantine.Text, Max: 500},
    {Name: "mentioned_emails", Kind: quarantine.List},
}

safe, dropped := triage.Narrow(readerSaid, b.Handles(), taskID, "reader:m2")
```

Choices from a list, yes/no answers and bounded numbers cross as values. Free
text and lists are stored, labelled untrusted, and replaced by handles.
Anything the schema does not name is dropped. `safe` is what the planner may
see.

Keep schemas tight. Every enum value and every yes/no answer is a small
channel from content to the planner.

## Writing a tool

A tool implements three methods:

```go
type Tool interface {
    Name() string
    Describe(verb string, args map[string]any) (Action, error)
    Execute(ctx context.Context, verb string, args map[string]any) (Result, error)
}
```

The broker depends on a tool being honest about itself. The checklist:

- **Say exactly what the call touches.** `Action.Resource` is `kind:path`,
  such as `files:/Notes/acme.md` or `web:docs.example.com`. Grants are matched
  against it, so it must be specific. Do not tidy a path yourself: refuse one
  that is not already clean. A tool that quietly turns `/Notes/../Legal/x`
  into `/Legal/x` is doing the attacker's work.
- **Classify the effect honestly.** `policy.Send` for anything that can carry
  information out of the office. That includes fetching a URL, sending an
  invitation, sharing a file with an outside account, posting to a webhook.
  When in doubt, it sends.
- **List what else is touched** in `Action.Also`. Attaching a file is a read
  of the file. Replying to a message is a read of the message. Each needs its
  own grant, and each is written to the log with the call. If the same thing
  has a second name, such as what a link leads to, list that too: grants and
  rules go by names.
- **Declare the payload.** `Action.Payload` names the arguments that carry
  content rather than deciding a destination: a subject, a body, a file's
  text. For a send, everything else is treated as a destination, so list only
  what truly is content. Payload arguments are also kept out of the log.
- **Look destinations up yourself where you can.** The reference mail tool
  addresses a reply to the sender on record. It does not take the address from
  an argument.
- **Draw the preview from the values you were given.** `Preview.Fields` is
  what the person sees. `Preview.Title` is also written to the log, so it
  should name the action and where it goes, and never quote content.
- **Return content as `Untrusted`.** Everything that came from a message, a
  file or a page, including file names. Only ids, counts and flags belong in
  `Output`.
- **Keep content out of `Summary` and out of errors where you can.** A summary
  is written to the log as is.
- **`Describe` must not act**, and must return an error for a verb it does not
  know or arguments it cannot use.

`simoffice/simoffice.go` follows all of these and is the place to copy from.

If the code that does the work is not yours to review, or is not Go, make it a
[connector](connectors.md) instead. Then none of this rests on the program.

## Direct actions

Two paths exist outside any task. Both accept only verbs listed when the
broker was configured. Those lists are written into the log each time the
broker starts, and the verifier checks every direct action against them.

- `Broker.Act` is for a signed-in person doing something themselves: uploading
  a document, changing who has access. Your application must have
  authenticated them. Models never come through here.
- `Broker.System` is for the few things the system does unprompted, such as
  flagging a message the early-warning patterns caught. It never sends,
  whatever is listed.

## What you are responsible for

The broker is a library in this release. The application that embeds it is
inside the trust boundary.

- **Knowing who people are.** `StartTask`, `Approve`, `Decline` and `Act` take
  a name and record it. They do not verify it. Sign people in, and decide who
  may approve what.
- **Keeping the token away from content.** A token is a bearer credential for
  one task. It must never be placed where a model could repeat it into
  something that leaves.
- **Showing approvals properly.** `Broker.Pending` gives you the preview, the
  reason the action is asking, and the label of every argument. Show the
  person where each value came from. Do not let a model summarize it for them.
- **Rate.** Nothing here limits how often an agent asks for approval.
- **Protecting the log's signing key.** Whoever holds it can sign a different
  history.
- **Running one broker per log.** `logstore.Store` supports a single writer.

## Restarts

The broker's signing secret, its running tasks, its pending approvals and its
handles live in memory. When the process stops, all of them are gone: every
token becomes invalid and every pending approval is void. When it starts
again it writes a `started` record, and the verifier treats anything from
before that point as closed. An action that was allowed but has no recorded
outcome before a restart is reported as a warning, because it may have been
cut off half way.

A program that wants tasks to survive gives the broker a `broker.State`. It
has three methods: save some bytes, load them, and read the log back from a
given record. At the start, for each saved task, the broker reads the log
from the task's `plan_approved` record on, and:

- drops the task if that record is not the one that was saved, if the task
  has ended since, or if an earlier restart did not pick it up;
- rebuilds from the log what the receipt needs: the task's records and
  approvals;
- asks the tool to describe each waiting action again, and drops it if
  anything about it, from the resource to the preview, differs from its
  `needs_approval` record;
- makes a new token. `Broker.Resumed` hands it out. Tokens from before the
  restart are void, including ones made with `Delegate`, and so are handles.

The `started` record then lists the tasks that go on and the requests that are
still waiting. The verifier accepts nothing from before the restart that is
not on that list, and nothing on it that was not open.

What is saved decides what can come back, so an implementation has to notice
if it was changed. `service/state.go` seals it with a key derived from the
log's signing key, stores the log's checkpoint with it, reads the log
through the verifier's own code, and asks the log's witnesses, if it has any,
whether they know a later state.

## Where the two libraries meet

`logstore` writes the log with Tessera. `audit` and `receipt` read it with
torchwood and `golang.org/x/mod`. They agree on nothing but the published
formats: the files on disk ([tlog-tiles](https://c2sp.org/tlog-tiles)), the
signed checkpoint, and the proof inside a receipt
([tlog-proof](https://c2sp.org/tlog-proof)). `logstore` is the only package
that imports Tessera, and it builds on Unix only. Everything the verifier is
made of builds everywhere.

They meet once more at a [witness](witnesses.md). Tessera's client asks it to
countersign, and `witness` answers with torchwood and `golang.org/x/mod`, over
[tlog-witness](https://c2sp.org/tlog-witness).
