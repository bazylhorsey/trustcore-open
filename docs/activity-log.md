# The activity log

Every decision the broker makes is written to the activity log, and the record
that allows an action is written before the action runs. This document
describes what the log is made of, what each record says, and exactly what the
verifier checks.

For what a valid log does and does not prove, read the section on the log in
[threat-model.md](threat-model.md). The short version: it proves the records
are the ones the box signed. It does not prove the box was honest when it wrote
them.

## Reading one

You need the log directory and the box's public key. Nothing else, and no
network.

```sh
trustcore-verify log     <directory> --key <public key>   # check it
trustcore-verify records <directory> --key <public key>   # read it
```

`log` checks the signature, every record, and the rules. `records` lists what
happened, in order. Each record is checked against the signed checkpoint
before it is shown, so nothing in the listing is taken on the box's word. Part
of the listing for the demo (`go run ./examples/demo`):

```
 6  2026-12-05 05:46:32 UTC  denied          planner, for dana  send mail:send  [task_ce2edee817772c9a]
      this task has no grant to read files:/Legal/acme-contract.md; 'to' came from untrusted content (reader:m2#mentioned_emails); content can't choose where things go
        attachments  ["/Legal/acme-contract.md"]
        body         not copied: 13 bytes, sha256:3649afd4073b...
        subject      not copied: 9 bytes, sha256:0488acc63d8b...
        to           not copied: 32 bytes, sha256:0c7ef5bede8b...   <- content, from reader:m2#mentioned_emails
        along with it: read files:/Legal/acme-contract.md

15  2026-12-05 05:46:32 UTC  needs approval  planner, for dana  send mail:send  [task_ce2edee817772c9a]
      'to' is the sender of a message the task read; this sends something outside the office
        body     not copied: 41 bytes, sha256:b73d6f60390c...
        subject  not copied: 19 bytes, sha256:eaae717c222a...
        to       "lena@parkconsulting.example"   <- the sender of a message, from mail:inbox/m1#from

16  2026-12-05 05:46:32 UTC  approved        dana  send mail:send  (answers 15)  [task_ce2edee817772c9a]
      dana approved: Send email to lena@parkconsulting.example
```

`records --raw` prints each record exactly as it is in the log, one per line,
for other tools to read. `records --task <id>` shows one task.

## On disk

The log is a [tile-based transparency log](https://c2sp.org/tlog-tiles). That
is a published format, not ours, and any software that implements it can read
the directory:

```
log/
  checkpoint            the signed statement of the log's size and root hash
  tile/0/000            hashes: level 0, tile 0 (256 hashes of 32 bytes)
  tile/0/001.p/44       a partial tile: the first 44 hashes of tile 1
  tile/1/000.p/1        level 1, and so on up
  tile/entries/000      records 0 to 255, each after its two-byte length
  tile/entries/001.p/44 a partial bundle: records 256 to 299
  .state/               the writer's own working files; not part of the format
```

To hand a log to someone, copy `checkpoint` first and `tile/` after it, and
give them the public key. `.state/` is not needed. A copy made in that order
checks out even if the box kept writing while it was being made.

### The checkpoint

A [checkpoint](https://c2sp.org/tlog-checkpoint) is three lines and a signature:

```
frontdesk.harborstreet.example/activity
21
IS9/5pOK0Q0WYBCT9V1u3Awt7gKAn2otlm1XZ1Hhs7I=

— frontdesk.harborstreet.example/activity 1Nmb9HhisI+dxqrn0R3owLJrZDt3fe1L3aM0HxKRjkIe9yT6ojNWKeoo7iY0W8OYmzM+WjV1yGN06mwl0f2WGnUrcgs=
```

The log's name (its origin), the number of records, and the root of a Merkle
tree over all of them. Change, remove or reorder any record and the root is
different. The last line is an Ed25519 signature by the box, in the
[signed note](https://c2sp.org/signed-note) format. If the log has
[witnesses](witnesses.md), their
[cosignatures](https://c2sp.org/tlog-cosignature) follow, one line each.

### The public key

```
frontdesk.harborstreet.example/activity+d4d99bf4+AWKhEqAxvMJF5nNxmiSbMhTTcum5qNZ5PwcS2ox1ZPYj
```

The log's name, a short key id, and the key. This one line is everything a
verifier has to trust. It should reach whoever checks the log by a path the
box cannot tamper with: printed at install time, or kept by the IT provider.
The private half never leaves the box.

## Records

A record is one line of JSON. The exact bytes of that line are what the tree
commits to; a verifier hashes the bytes it was given and never re-encodes
them.

Two types of record exist in this release. Each says which it is in `type`.

| `type` | What it is |
| --- | --- |
| `activity-entry/v1` | One decision. Described below. |
| `ai-receipt/v1` | The statement a task leaves behind. See [receipts.md](receipts.md). |

A verifier skips record types it does not know and says how many it skipped.

### Fields of an activity record

| Field | Meaning |
| --- | --- |
| `type` | `activity-entry/v1` |
| `time` | When, in UTC, by the box's own clock. `2026-12-05T05:46:32.450953Z` |
| `decision` | What was decided. One of the values in the next table. |
| `actor` | Who the record is about: `planner`, `reader`, `person` or `system`. |
| `who` | The signed-in person behind it: who approved, or who the task runs for. |
| `task` | The task it belongs to. Absent for things done outside any task. |
| `tool`, `verb` | What was asked for, through which tool. |
| `resource` | What it acts on, as `kind:path`. `files:/Notes/acme.md`, `web:example.com` |
| `effect` | `read`, `write` (changes something inside the office) or `send` (sends something outside it). |
| `also` | What else the action touches, each with its own `resource` and `verb`. Attaching a file is also a read of that file. |
| `args` | The arguments. Content appears as a digest; see below. |
| `labels` | Where each argument came from. |
| `payload` | Which arguments carry content rather than deciding a destination. |
| `reason` | Why, in plain words. |
| `ref` | The index of the earlier record this one answers. |
| `detail` | Facts particular to the decision. |

### Decisions

| `decision` | Written when | `ref` points to | `detail` |
| --- | --- | --- | --- |
| `started` | the broker starts | | `release`: what the box says it runs, and under `policy` the digest of the [office's own rules](office-rules.md) if it has any. `direct`: what people and the system may do outside a task. `resumed`: the tasks it picked up from before, each with the records of its requests that are still waiting. `not_resumed`: why it picked up nothing, when it tried. |
| `plan_approved` | a person approves a plan; a task and its grant begin | | `scopes`: the grant, as data. `expires`. `request`: a digest of the person's own words. |
| `delegated` | a narrower grant is made for a sub-agent | | `scopes` |
| `denied` | an action is refused | | |
| `needs_approval` | an action is waiting for a person | | `approval`: its id. `preview`: the title of what the person is shown, and a digest of all of it. |
| `approved` | a person says yes | the `needs_approval` record | |
| `declined` | a person says no | the `needs_approval` record | |
| `allowed` | an action has passed every check and is about to run | the `approved` record, if there was one | |
| `executed` | the action ran | the `allowed` record | how many sources and outputs it reported |
| `failed` | the action was tried and failed | the `allowed` record | `error` |
| `access_ended` | a task is over and its grant revoked | | how many pending approvals were cancelled |
| `note` | something worth recording that authorizes nothing | | free form |

An action that needs a person leaves four records, each pointing at the one
before:

```
needs_approval -> approved -> allowed -> executed
```

One that does not leaves two: `allowed`, then `executed` or `failed`.

`allowed` is written before the tool runs, and `executed` after. If the power
goes between the two, the log shows an action that was allowed and has no
outcome. The verifier reports that as something to look at, because the action
may have happened.

### A grant, as it is recorded

```json
"scopes": [
  {"resource": "mail:inbox",   "verbs": ["list", "read"], "approval": false},
  {"resource": "files:/Notes", "verbs": ["read"],         "approval": false},
  {"resource": "mail:send",    "verbs": ["send"],         "approval": false,
   "constraints": {"to": ["billing@brightline.example"]}}
]
```

Each scope names a resource (which covers everything beneath it), the verbs
allowed there, whether every use asks a person first, and any arguments whose
values the plan fixed. The plan is in the log as data so that a verifier can
check every later action of the task against it.

## What the log does not copy

The log names what was touched and where things went. It does not copy what
was in them. An argument is written as a commitment instead of its value when
any of these holds:

- the tool declared it as payload: a subject, a body, the text of a file;
- its label says it came from content;
- its label says it is private;
- it is larger than 1,024 bytes.

A commitment gives the size and the SHA-256 digest of the value:

```json
"body": {"$bytes": 41, "$digest": "sha256:b73d6f60390ca97a880e50c40802f0baeeabd8b38c03265f88a6d95798226531"}
```

For a string the digest is over the string's bytes. For anything else it is
over its JSON form. If you hold the document, you can check that it is the one
the log refers to:

```sh
printf %s "Tuesday at 10 works. I'll send an invite." | sha256sum
# b73d6f60390ca97a880e50c40802f0baeeabd8b38c03265f88a6d95798226531
```

The same holds for the rest of a record: the person's request is logged as a
commitment, a preview as its title plus a digest of the whole screen, and a
tool's error message as a commitment whenever the call carried content.

Digests also tie records together without showing anything. In the demo, the
hijacked assistant tried to email a body of 65 bytes with digest
`sha256:f574fa69...` to an outside address. The receipt lists the file
`/Notes/acme.md` as read, with the same digest. The log shows that the whole
file was about to leave, and holds not one word of it.

Four things to know:

- **Names are logged.** The log always says what an action touched or tried to
  touch, even when content supplied the name: the file an email told the
  assistant to attach is named in the record of that refused attempt. That is
  the point of the log. It also means paths, hosts, message ids and the names
  of people are in it. Treat a log as confidential.
- **A digest is not encryption.** Someone who can guess a short value can hash
  the guess and compare. A one-word subject is not hidden from a determined
  reader.
- **Recipients are readable**, including the address a message came from when
  the assistant replies to it. Who something was sent to is what the log is
  for.
- **Some text is written as given**: a plan's one-line summary, a tool's
  one-line description of what it did, a preview's title, and the reason for a
  decision. Tools and plans should describe actions there and never quote
  documents. [architecture.md](architecture.md) has the checklist for tools.

Whatever looks like a commitment in the log is one. A caller cannot pass a
value of that shape and have it logged as if something else had been hidden.

Sizes are bounded. A set of arguments over 16 KiB is replaced by one
commitment to all of it, and a record is at most 60,000 bytes.

## Labels

Every argument of every call has a label:

```json
"to": {"trust": "untrusted", "source": "mail:inbox/m1#from", "kind": "sender", "sensitivity": "normal"}
```

| Field | Values |
| --- | --- |
| `trust` | `trusted`: written by the planner, which never sees content. `untrusted`: it came from content. |
| `source` | Where it came from: `plan`, or the resource and field, such as `files:/Notes/acme.md#text`. |
| `kind` | For untrusted values: `content`, or `sender` for the address a message really came from. |
| `sensitivity` | `normal` or `private`. |

Labels are what let a verifier re-apply the second rule from the log alone:
no argument that decides a destination may carry an untrusted label, except a
sender's address that a person approved.

## What the verifier checks

### 1. That this is the log the box signed

- The checkpoint names the log the key belongs to and carries that key's
  signature.
- Every record hashes into the checkpoint's root. One changed byte anywhere
  fails this.
- The number of records read is the number the checkpoint commits to.

If any of these fails the verifier stops with "This log cannot be trusted as
it stands" and reports nothing else.

### 2. That it has only grown

`trustcore-verify log --remember <file>` saves the checkpoint in a file you
keep away from the box. Next time, it first checks that every record the saved
checkpoint committed to is still there, unchanged and in the same place. A
box rolled back to an older state, or a history rewritten from some point on,
fails here. If the check fails, the saved file is left as it was: together
with the log, it is the evidence.

Without a saved checkpoint, a verifier can tell that a log is internally
intact. It cannot tell that the end has been cut off.

### 3. That somebody else saw the same log

With `--witness`, the checkpoint must also carry the countersignature of each
[witness](witnesses.md) you name, or the result is FAILED. The verifier then
still reports everything else it found. Signatures by names you gave no key
for are mentioned as not checked: anyone can write such a line.

### 4. That the records follow the rules

The verifier replays the records in order and checks each against the rules
the broker is supposed to enforce. A finding names the record, the rule, and
what was found. **Problems** are things an honest broker never writes.
**Warnings** are worth a look and break no rule.

| Rule | A problem is reported when |
| --- | --- |
| an action runs only inside a grant | an allowed action of a task is not covered by any part of its approved plan: the verb, the resource, the fixed arguments, a destination the plan left closed, or something else the action touches. Also when the plan said to ask first and no approval is on record, when a plan does not record its grant, or when it runs out, and when something done outside a task is not on the list the broker started with. |
| content never chooses a destination | an allowed action has an untrusted value in an argument that decides where something goes. A sender's address is accepted only with an approval. |
| a named person approves every send | an allowed action that sends does not lead back to an approval, or the system sent something on its own. |
| what ran is what was shown | the arguments, their labels, which of them carry content, the effect, or what else the action touches differ between what a person was shown, what they approved, and what ran. |
| every outcome answers an earlier record | an approval, an allowed action or an outcome does not refer to an earlier, open record of the right kind that describes the same action, or refers to one that was already answered. |
| nothing happens outside a task's lifetime | a record belongs to a task that never started or has ended, a task id is used twice, or an action was allowed more than a minute after its grant ran out. |
| a restart ends all access | a task that began before the broker last started is used after it, and the record of that start does not list it. Also when that record lists a task, or a waiting request, that was not open at the time. |
| decisions by people carry a name | a plan, an approval or a refusal by a person has no name on it. |
| the log does not copy content | an argument that carries content is in the log as a value and not as a commitment. |
| a receipt matches its task's records | a receipt names the wrong log, task or person, commits to records other than the ones in the log, stops before the task ended, or lists approvals that differ from the log's. |
| readable record | a record does not parse, two readers of JSON could read it differently (a name that is there twice, bytes that are not text), its time is not in the form above, or an action was allowed without a stated effect. |

| Rule | A warning is reported when |
| --- | --- |
| unfinished business | an action was allowed and has no outcome, an approval was never acted on, or a task ended without a receipt. |
| an action runs only inside a grant | the plan fixed the value of an argument that the log holds only by digest, so that limit could not be checked. |
| time moves forward | a record's time is earlier than the one before it. |
| nothing happens outside a task's lifetime | an action finished after its task's access had ended. |
| unknown record type | a record or a decision is of a kind this version does not know. |

The check of the first rule runs against the plan as the person approved it.
An action taken under a narrower grant made for a sub-agent is inside the plan
too, so it passes.

The replay catches a log that contradicts itself. A box that writes a
consistent fiction passes it. See the threat model.

The tables above say what is checked. [verification.md](verification.md) says
how, step by step, with every odd case, for someone who wants to write a
verifier of their own. [`crosscheck`](../crosscheck) holds one, in Python, that
shares no code with this one.

## Results for programs

`trustcore-verify log --json` prints the same result as JSON: `ok`, the
counts, `problems` and `warnings` (each with `record`, `rule` and `what`), and
`history` when `--remember` was used, and `countersigned` when there was
anything but the box's signature to look at. The exit status is 0 if everything
checked out, 1 if something did not, and 2 if the command could not run.

In Go, [`audit`](../audit) is the library behind the command: `audit.Open`,
`Log.Check`, `Log.Extends`, `Log.CheckReceipt`, and `audit.Replay` for records
that come from somewhere else.

## Writing one

[`logstore`](../logstore) writes the log with
[Tessera](https://github.com/transparency-dev/tessera) and its plain-filesystem
driver.

- `logstore.GenerateKey(origin)` makes the key pair. The origin is the log's
  name and should be unique to the box, such as
  `frontdesk.example-office.test/activity`.
- One process may write a log. The directory is created readable by its owner
  only.
- `Append` returns once the record is durably part of the log. A new signed
  checkpoint is published at most once a second by default, and a record can
  be proven to someone else only once a checkpoint covers it.
- `Close` publishes a final checkpoint.

Anything that implements `journal.Log` can stand in for it. `journal.Memory`
does, for tests.

## Stability

`activity-entry/v1` may gain fields and decisions. A reader should ignore
fields it does not know, and the verifier reports decisions it does not know
as warnings. A change that alters the meaning of an existing field will be a
new type, `activity-entry/v2`, written alongside the old one.
