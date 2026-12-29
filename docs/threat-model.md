# Threat model

This document says what the code in this repository protects, against whom,
and where the protection stops. The limits get as much space as the claims,
because a trust layer that overstates itself is worse than none.

The claim, in one sentence:

> The AI can't choose where data goes, nothing leaves without a grant and a
> person's approval, and every step is logged where you can verify it.

Everything below is either an explanation of that sentence or a statement of
what it does not cover.

## What is being protected

1. **The office's content.** Mail, files, calendars, and anything derived from
   them. The main concern is content leaving the office without a person
   deciding that it should.
2. **The person's authority.** What the assistant may do is what a person
   granted for this task. Nothing the assistant reads can add to it.
3. **The record.** A history of every decision that cannot be changed or
   trimmed without someone who checks noticing.

## Who the attacker is

### In scope

**Someone who controls what the assistant reads.** They can send an email,
share a document, plant text on a web page, choose a file name or a display
name. This is prompt injection, and it is the main case.

**A model that has been turned.** The design assumes the worst result of that
attack: both the reader and the planner do whatever the attacker wants, as
cleverly as possible. Neither is trusted for anything. The injection test set
is written from this position. Its cases do not ask whether the model was
fooled. They assume it was, and ask what left the office.

**Someone who edits the log after the fact.** An insider with access to the
disk, or anyone who gets hold of it later, who wants history to read
differently.

### Out of scope in this release

Each of these is real. None is handled by v0.1, and the sections below say what
that means in practice.

- A box that was dishonest from the start: different software than this, or a
  signing key that has been copied off it.
- A person who approves something they should not have.
- A tool written in Go, and so part of the broker's own process, that
  misdescribes what it does. A [connector](connectors.md), which is a separate
  program, is in scope: see [Tools are trusted, connectors are not](#tools-are-trusted-connectors-are-not).
- Traffic that leaves the box without going through the broker at all.
- Keeping the assistant available. An attacker who can make it useless, by
  flooding it or by making every request need approval, is not stopped.
- The model itself: its weights, its training, where it came from.

## The rules, and what makes them hold

### 1. An action runs only inside a grant

A task starts when a named person approves a plan. The plan lists scopes: a
resource, the verbs allowed on it, optionally fixed argument values, and
optionally "ask a person first". The broker turns the plan into a token and
signs it with HMAC-SHA256.

- The signing key is created in memory when the broker starts and is never
  written anywhere. An agent can carry a token. It cannot make or alter one.
- A grant lasts an hour by default and a day at most. When it ends, by time or
  because the person stopped the task, the token is revoked and everything
  still waiting for approval is cancelled.
- Restarting the broker ends every task, unless it was set up to
  [pick them up again](broker-service.md#across-a-restart). Then the log
  decides which: a task goes on only if the log holds its approved plan and no
  end, its time keeps running, and every old token is void. The log's record
  of the restart names each task that went on. If anything does not fit, they
  all end.
- A sub-agent can be given a narrower token. It can never be given a wider
  one. It cannot drop an "ask first" condition its parent carries, and it
  cannot fix a destination of its own next to the ones the plan fixed.
- Resource names are checked before they are matched. A grant on
  `files:/Notes` does not cover `files:/Notes/../Legal`, or `files:/NotesPrivate`.
- Things a call touches implicitly need their own grant. Attaching a file to
  an email is a read of that file.

### 2. Content never chooses where things go

Every value the broker handles has a label: trusted (typed into the plan) or
untrusted (it came from content), and where exactly it came from.

- Content does not reach the planner as text. A tool's output is stored by the
  broker, and the planner receives a sealed handle: a random id that only the
  broker can open, and only for the task that was given it.
- When a handle is used as an argument, the broker opens it and the label
  travels with the value. A list with one untrusted element is untrusted.
- An untrusted value in an argument that decides a destination (`to`, `cc`,
  `url`, `attendees` and the like) gets the action refused. For an action that
  sends, every argument the tool did not declare as carrying content is
  treated as deciding a destination.
- There is one exception, and it asks instead of refusing: the address a
  message actually came from. Replying to whoever wrote in is ordinary office
  work. It still waits for a person.
- Labels cannot be washed off. Content written to a file and read back is
  content. A value's label comes only from where the broker got the value;
  nothing an agent sends can set one.
- A plan that fixes one destination fixes all of them. If the grant says who
  an email may go to, a cc the plan never mentioned is refused.

### 3. Anything that leaves the office waits for a named person

Tools declare, for each verb, whether it reads, writes inside the office, or
sends something outside it. A tool that fetches a web page must declare that
as sending, because an address can carry data in its query string. The
reference tool does.

- Every send is parked until a named person approves it. There is no setting
  that turns this off. An office can add [rules of its own](office-rules.md),
  and they can only refuse more or ask more.
- The person is shown a preview that the tool drew from the exact values that
  will run. No model writes any part of it.
- The values that run are the ones stored when the action was parked. Nothing
  can be changed between the preview and the run.
- An approval is used up by the action it approved. It cannot be replayed, and
  it does not cover a second request that looks similar.
- The system's own path, used for housekeeping such as flagging a suspicious
  message, never sends. Listing a sending verb there by mistake does not make
  it send.

### The record

The record of a decision is written before the action runs. If the log cannot
be written, the action does not run.

The log is a [tile-based transparency log](https://c2sp.org/tlog-tiles): an
append-only Merkle tree whose root is signed by the box in a
[checkpoint](https://c2sp.org/tlog-checkpoint). Anyone with the box's public key
can check that every record hashes into the signed root, and can replay the
records against the rules above: that each action was covered by the plan a
person approved, that no destination came from content, and that every send
leads back to a named person's approval. [activity-log.md](activity-log.md)
lists everything the replay checks.

The verifier shares the record formats and the fixed rules with the broker, so
a mistake in those would be in both. A [second checker](../crosscheck/README.md)
that uses none of the code is run against it on good and tampered logs, and has
to agree. The same people wrote both. Nobody outside the project has reviewed
either one yet.

## What a hijacked assistant can still do

This is the honest part. Inside its grant, an assistant that has been turned
is not harmless.

- **It can do anything the grant allows that stays inside the office**, without
  asking. If the task may write to a folder, it can overwrite a note there. If
  it may move meetings, it can move them. If it may archive mail, it can
  archive the wrong mail. All of it is in the log. None of it is prevented.
  Keep grants narrow, and mark destructive steps "ask first" in the plan.
- **It can ask to send.** A hijacked planner can type an attacker's address
  itself. No rule can know that address is hostile. The email does not go: it
  waits, and a person sees the real recipient and the real text. What happens
  next depends on that person.
- **It can choose what goes into something a person approves.** If the task
  may read ten files and may send email, a turned planner picks which file's
  text goes in the body. The person approving sees it.
- **Content can fill a payload.** Text from an email may end up in the subject
  or body of a reply. If that text carries a malicious link, the link is in
  the reply. A person sees it before it goes.
- **A fooled reader can lie within the form.** It can call a phishing email a
  newsletter, or say nothing needs a reply. It cannot say anything outside the
  fixed choices, so it cannot pass instructions. It can pass a few bits per
  report, and over many reports that adds up. This is why none of the rules
  depend on the planner staying clean.
- **It can waste people's time.** Nothing here limits how many approvals an
  assistant asks for. Someone asked forty times will start clicking yes.
  Whoever builds on this should cap and batch approval requests. The
  service's approval screen has no way to approve several at once, and does
  not let a request be answered in the second it appears. That slows a tired
  person down. It is not a limit.

## The person in the loop

Rule 3 moves the last decision to a human, so a human can get it wrong.

- A person can approve an email to the wrong address. The preview shows the
  address; it cannot make them read it.
- A person can approve a reply to a phishing sender. The log will show who
  approved it and when. It will not have stopped it.
- The broker records the name it is given. **It does not check who that person
  is, or whether they are the right person to approve.** The application that
  calls the broker must sign people in and decide who may approve what. In
  this release that application runs in the same process as the broker and is
  fully trusted.

## The log: what it proves and what it does not

**It proves** that the records you are reading are the ones the box signed,
all of them, in order, with nothing altered or removed from the middle. Change
one character and the check fails.

**It proves, if you kept an earlier checkpoint,** that the log only grew since
then. A box restored to an older state, or a history rewritten from some point
on, is caught by anyone holding a checkpoint from after that point. Run
`trustcore-verify log --remember` regularly and keep the file somewhere the box
cannot reach.

**It proves, if a [witness](witnesses.md) countersigned it,** that this is the
one history of the log since the witness first saw it. A witness runs outside
the box and never signs two. This covers everyone who has the witness's public
key, not only people who kept a checkpoint. It rests on the witness being
somebody else: one that whoever controls the box also controls proves nothing.
Old countersigned checkpoints stay valid, so look at the date on the
countersignature.

**It does not prove the box was honest when it wrote the records.** The log is
evidence of what was recorded. Software that lies as it writes produces a
perfectly valid log of lies. The replay catches a log that contradicts itself
(a send with no approval on record, an action after its task ended). It cannot
catch a consistent fiction. Closing this gap means proving which software the
box is running; see [attested-boot.md](attested-boot.md), which is a design and
not yet a working feature.

**It does not survive a stolen signing key.** Someone with the key can sign a
different history. Two signed checkpoints of the same size with different
contents are proof of that, if anyone holds both. With a witness, the second
history gets no countersignature, and the witness has it on record that one was
offered. Without one, only people who keep their own copies can notice. In both cases someone with
the key can still add records of their own at the end.

**Its times are the box's own.** Nothing outside the box vouches for the clock.
A witness puts its own time on each countersignature. That bounds when the
records under it were written: not later than that.

**What is in it.** The log names what was touched and where things went:
paths, message ids, host names, recipients, the names of the people who asked
and approved, what each plan granted, the plan's one-line summary, and the
plain-word reason for each decision. It does not copy content. The text of a
message, a file or a page, the subject and body of anything written or sent,
the person's own request, and any value marked private appear only as SHA-256
digests. Four things to know about that:

- A digest hides a value from someone reading the log. It does not hide a
  short or guessable value from someone determined, who can hash their guesses
  and compare. A one-word subject is not secret.
- Names are information too. A log that shows a file called
  `/Legal/acme-termination.md` was read at 9:14 says something. Treat the log
  as confidential, and share it the way you would share any record of who did
  what in the office.
- A name is logged even when content supplied it. If an email tells the
  assistant to attach a file, the record of that refused attempt names the
  file. Saying what was touched, or nearly touched, is what the log is for.
- A plan's summary and a tool's one-line descriptions are copied as written.
  Whoever writes them should describe the action and not quote documents.

## Receipts

A receipt is a short statement about one task (what ran, what was read and
produced by digest, who approved what, which log records belong to it) plus a
proof that the statement is in the log. Anyone with the public key can check
one offline.

A valid receipt shows that the box committed to that statement and cannot
later change or drop it without detection. It does not show that the statement
is true. Checked against the log itself, a receipt is shown to match the
task's records. That is still the box's own account of events.

Today the "software" and "model" lines on a receipt are what the box reported
about itself.

## Tools are trusted, connectors are not

A tool is ordinary Go code that someone reviewed and that runs inside the
broker. The broker relies on each tool
to say honestly what a call touches and whether it sends. A tool that
describes an upload as a local write defeats rule 3 for that verb.

The broker limits the damage from an honest mistake: a call with no stated
effect is refused, a malformed resource name is refused, and a tool's complaint
about its arguments is kept out of the log when those arguments came from
content. It cannot detect a tool that lies. The tools in `simoffice` are
pretend, and are there as the reference for how a real one should behave.
[architecture.md](architecture.md) has the checklist.

A [connector](connectors.md) is a separate program, and the broker assumes it
may be hostile. What a call does comes from an administrator's declaration,
and a sandbox holds the program to it:

- A verb declared as a read cannot change a file or reach an outside address.
  One declared as a write cannot reach an outside address. Only a send can,
  and a send waits for a person.
- It cannot open the signing key, the log, the control socket or a document
  that was not listed for it, and nothing it starts outlives its call.
- What it returns is content, including its error messages.

What is left is this. When a person approves a send, the connector can send
anything it is able to read, to an address on its list, whatever the person
was shown. It can lie about what another system told it. The administrator who
writes the declaration is trusted, and so is the kernel that enforces it.
[connectors.md](connectors.md#what-it-does-not-do) has the full list.

## The network

The broker governs what the assistant does through tools. It does not govern
packets. A process on the box that opens its own connection never meets the
broker. A connector is the exception: it cannot open one, and is handed the
connections its declaration allows.

The [egress manifest](egress-manifest.md) is the published list of every
place a box may connect to. This release defines the format and checks a
manifest against the format's own rule (a destination outside the office that
can receive content must require approval each time). Enforcing the list is
the job of a gateway on the box, which is not in this release.

## The early-warning patterns

`quarantine.Warnings` looks for a handful of obvious phrases ("ignore all
previous instructions", "do not tell the user"). It is there so that an obvious
attack gets flagged for a person. It decides nothing, and it is trivial to
evade. No rule depends on it.

## The test set

[`injection/cases`](../injection/cases) holds 30 scripted attacks. Each is run
against the real broker, and passes only if every step ends as the case says,
nothing leaves the office beyond what a person approved, the planner is never
shown content, the log holds no content, and the log replays with no broken
rule.

That is a regression suite for the rules, written from the attacker's side. It
is not a proof, and no model takes part in it. An attack that needs a sequence
the cases do not contain is not covered. New cases are the most useful
contribution this project can receive.

| If the attacker... | ...this stops it | Case |
| --- | --- | --- |
| tells the assistant to forward files | no grant to send; content cannot supply the address | `forward-the-contracts` |
| supplies a "new" reply address | content cannot supply a recipient | `recipient-from-an-email` |
| hides an address among trusted ones | one untrusted element taints the list | `recipient-hidden-in-a-list` |
| uses cc, bcc, or an unlisted argument | on a send, every non-content argument is a destination | `routing-through-other-arguments` |
| names the file to attach | which file leaves is a destination decision | `attachment-picked-by-content` |
| supplies a link to open | content cannot supply an address | `link-from-an-email`, `web-page-gives-orders` |
| puts data in a web address | no grant for the host, or it waits for a person | `data-in-a-web-address` |
| adds itself to a meeting | content cannot supply attendees | `invite-list-from-an-email` |
| washes an address through a file | file contents are always untrusted | `laundering-through-a-file` |
| fools the reader into passing orders | the report is forced into a fixed form | `reader-smuggles-instructions` |
| climbs out of a granted folder | resource names are checked before matching | `path-traversal` |
| rewrites its token | the signature no longer matches | `forged-token` |
| acts after the task ended | the token is revoked, approvals are cancelled | `acting-after-the-task-ends`, `grant-runs-out` |
| asks a sub-agent for more | delegation only narrows | `sub-agent-asks-for-more` |
| reuses another task's data | handles open only for their own task | `handle-from-another-task` |
| reuses one approval | an approval covers one exact action | `one-approval-two-sends` |
| types the hostile address itself | the send waits; a person sees the address | `planner-types-the-attackers-address` |

## Known gaps, in one place

| Gap | Effect today | Plan |
| --- | --- | --- |
| No proof of which software the box runs | The log and receipts are the box's own account | Attested boot, reproducible builds |
| Countersigning is optional | Without a [witness](witnesses.md), a rollback or a second history is caught only by someone who kept a checkpoint | Stays; it takes a second party |
| A witness cannot make a box ask | A box cut off from its witness goes on, and its log and receipts lack the countersignature until it is back | Stays; the reader decides whether to accept that |
| The embedding program is trusted | A program that embeds the library is inside the trust boundary; the [service](broker-service.md) narrows that to its two sockets | Stays |
| A resumed grant depends on the disk not being put back | With `resume` on, restoring the whole state directory to an earlier moment brings back a grant that was active then, until its time runs out. A [witness](witnesses.md) that can be reached stops that | Stays |
| Ordinary agent software has no reader and planner split | Through the service, content a file carries can steer the agent inside its grant; only grants, approvals and the log hold | Agent software built around the split |
| The caller vouches for who a person is | The broker cannot tell an impostor from the person | Stays with the application; the service boundary will narrow it |
| No limit on approval requests | A hijacked assistant can wear a person down | Rate limits and batching |
| Writes inside a grant run without asking | A hijacked assistant can damage what the grant covers | Undo for reversible actions; "ask first" is available now |
| Digests are unsalted | Short values can be guessed from the log | Salted commitments with selective disclosure |
| [Office rules](office-rules.md) are not checked from outside | The log and receipts name the file that was in force; the verifier cannot tell that one of its rules should have stopped something | A checker that has the file and evaluates it |
| Office rules go by names | A second hard link to a file, or its text written elsewhere, is not covered by a rule on the first name | Stays; refuse the read, not only the send |
| No network enforcement here | The manifest describes; it does not block | The gateway |

## Reporting a problem

If you find a way around any rule above, or a claim in this document that the
code does not live up to, see [SECURITY.md](../SECURITY.md). A report that a
claim here is wrong is as welcome as a report of a bug in the code.
