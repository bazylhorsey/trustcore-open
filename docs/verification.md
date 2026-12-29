# How to check a log: the whole procedure

This document says everything a program needs to know to check an activity log
or a receipt. It is for someone who wants to write a verifier that uses none
of the code in this repository, and it refers to nothing in that code.

One such verifier is in [`crosscheck/`](../crosscheck). It is a single Python
file, written from this document, that needs nothing but Python. A test gives
it and `trustcore-verify` the same logs, good ones and tampered ones, and fails
if the two disagree about any of them.

What a log and its records mean is explained in
[activity-log.md](activity-log.md). What a good result does and does not prove
is in [threat-model.md](threat-model.md).

- [1. Building blocks](#1-building-blocks)
- [2. The checkpoint](#2-the-checkpoint)
- [3. Countersignatures](#3-countersignatures)
- [4. The records](#4-the-records)
- [5. That the log has only grown](#5-that-the-log-has-only-grown)
- [6. Reading a record](#6-reading-a-record)
- [7. The rules](#7-the-rules)
- [8. Receipts](#8-receipts)

If section 2 or section 4 does not hold, the log cannot be trusted at all, and a
verifier says nothing else about it. If both hold, the records are the ones the
box signed, and section 7 gives a list of **findings** about them. A finding is
a *problem* or a *warning*, is about one record, and has the name of a rule.

A log passes if sections 2 and 4 hold, section 7 finds no problem, and whatever
else was asked for holds too: countersignatures (section 3), or that it
continues an older checkpoint (section 5). Warnings do not make it fail.

## 1. Building blocks

**Bytes and text.** Text is UTF-8. "Line" means the bytes up to a line feed
(byte 10).

**Hashes** are SHA-256.

**Base64** is the standard alphabet with padding. Bits left over in the last
character are ignored.

**The tree** is the Merkle tree of
[RFC 6962](https://www.rfc-editor.org/rfc/rfc6962#section-2.1). A record's
*leaf hash* is the hash of a zero byte followed by the record. A node's hash is
the hash of a byte 1, the hash on its left and the hash on its right. The root
of a tree with no records is the hash of nothing. The root of a tree with one
record is its leaf hash. For *n* records, more than one, let *k* be the largest
power of two smaller than *n*: the root is the node over the root of the first
*k* and the root of the rest.

**A digest** is written `sha256:` and 64 hexadecimal digits in lower case.

**A key** is one line, in the form of
[signed notes](https://c2sp.org/signed-note):

```
<name>+<key id>+<base64 of: one byte for the algorithm, then the key>
```

The name is not empty and has no white space and no `+` in it. The key id is
eight hexadecimal digits: the first four bytes of the hash of the name, a line
feed, the algorithm byte and the key. A key whose id is wrong is not a key.

| Algorithm byte | Used for | The key |
| --- | --- | --- |
| 1 | a log | 32 bytes, Ed25519 ([RFC 8032](https://www.rfc-editor.org/rfc/rfc8032)) |
| 4 | a witness | 32 bytes, Ed25519 |

`trustcore-verify` also takes keys with algorithm 6, which is ML-DSA-44. No
box makes such a key today. A verifier may leave it out, and has to say that
it does not know the algorithm.

## 2. The checkpoint

The log is a directory. The file `checkpoint` in it is a
[signed note](https://c2sp.org/signed-note) that holds a
[checkpoint](https://c2sp.org/tlog-checkpoint). Whoever checks a log brings the
log's key from somewhere else.

**The note.** The file is text and has no control characters below 32 other
than the line feed. The last empty line in it separates the text from the
signatures. The text includes the line feed at its end and not the empty line.
What follows the empty line is one or more signature lines, at most 100, each
ended by a line feed:

```
— <name> <base64 of: four bytes of key id, then the signature>
```

The first character is an em dash (U+2014). The name follows the same rules as
in a key, and the base64 is at least five bytes. Anything else is not a signed
note.

Go through the lines in order. A line whose name and key id belong to a key you
were given must carry a good signature by it. If it does not, the whole note is
refused: a bad signature by a known key is never skipped. A second line by the
same key is skipped without a look. Lines by names or key ids you do not know
are skipped too, and count for nothing. Anyone can write such a line.

A log signs the text itself, with Ed25519.

**The text.** At most 1,000,000 bytes, and these lines:

1. the log's name;
2. the number of records, in decimal digits without a leading zero, below 2^63;
3. the root of the tree, in base64, 32 bytes.

More lines may follow. None of them is empty, and they mean nothing here.

**The check.** The note carries a good signature by the log's key, and the
first line of the text is the name in that key. If the number of records is
zero, the root is the hash of nothing.

## 3. Countersignatures

This part is needed only if whoever checks the log names
[witnesses](witnesses.md). It applies to the same checkpoint file, after the
check above.

A witness's signature is 72 bytes: a time in seconds since 1970, as eight bytes
with the highest first, and an Ed25519 signature over this text
([tlog-cosignature](https://c2sp.org/tlog-cosignature)):

```
cosignature/v1
time <the same time, in decimal>
<the text of the checkpoint>
```

The time is below 2^63.

Go through the signature lines again, now with the witnesses' keys as the ones
that are known. Then:

- If one witness's key was given, it must have signed.
- If a policy was given, its quorum must be met.

A policy is a text of lines. `#` starts a comment.

```
witness <name> <key> [<address>]
group   <name> <any, all or a number> <name> ...
quorum  <name>
```

It is the format [Sigsum](https://www.sigsum.org/) defined, except that keys
are written as above and that it names no log. A group is met when that many of
its members are: `any` is one, and a number is at least one and at most the
number of members. A group can only use names from the lines before it. There
is exactly one quorum. These are refused, because one witness would count twice
or nobody would count: the same key in two `witness` lines, a name that is a
member of a group more than once, whether of one group or of two, two lines
that define one name, and `quorum none`.

A missing countersignature makes the check fail. It says nothing against the
records, so a verifier can still report on them.

## 4. The records

The log is laid out in [tiles](https://c2sp.org/tlog-tiles). Let *n* be the
number of records in the checkpoint.

**Names.** A tile's number is written in groups of three digits, highest first,
with an `x` before every group but the last: tile 5 is `005`, and tile 1234067
is `x001/x234/067`. A tile with fewer than 256 entries is *partial*. Its name
has `.p/` and the number of entries after it: `005.p/17`.

**Record bundles.** Bundle *b* holds records 256*b* up to 256*b* + 255, or up to
the last one. It is the file `tile/entries/<number>`. In it, each record is
preceded by its length, as two bytes with the higher first. The file holds
exactly the records it should and nothing after them.

**Hash tiles.** Tile *t* on level *l* is the file `tile/<l>/<number>`. Level 0
holds the leaf hashes, 256 to a tile, in order. An entry on level *l* + 1 is the
root of the tree over the 256 entries of one full tile on level *l*. So level
*l* has *n* / 256^*l* entries, rounded down, and there are as many levels as
have at least one entry.

**When a partial tile is gone.** Once a tile is full, the box deletes its
partial versions. If the file of a partial tile or bundle does not exist, use
the first entries of the full one instead, and ignore what follows them there.
If the partial file does exist, it is the one that counts.

**The check.** Every record is there, and the root over all their leaf hashes is
the root in the checkpoint. Every hash tile is there too, has the right size,
and holds the hashes that follow from the records. A verifier that computes the
root from the records does not need the hash tiles. They are checked because
the next reader may rely on them.

## 5. That the log has only grown

Someone who kept an older checkpoint of the same log can check that nothing
was taken out or changed since. The older checkpoint passes section 2 with the
same key. Its number of records, *m*, is not above *n*. The root over the first
*m* records of the log is the root in it.

If this fails, the log was cut short or rewritten.

## 6. Reading a record

A record is JSON ([RFC 8259](https://www.rfc-editor.org/rfc/rfc8259)). Readers
of JSON differ in the odd cases, and a record that reads one way here and
another way there would be a way to hide something. So a record is
**unreadable** if any of these is true:

- it is not valid UTF-8, or it has half of a surrogate pair in it, such as
  `"\ud800"`;
- an object in it, at any depth, has two members with the same name, after
  escapes are resolved;
- anything but white space follows the value;
- arrays and objects are nested more than 1,000 deep.

Names are compared exactly. `Task` is not `task`.

The value of a member has a kind:

| Kind | What it is |
| --- | --- |
| text | a string |
| yes or no | `true` or `false` |
| index | a number from 0 to 2^64 - 1, written in digits only |
| integer | a number from -2^63 to 2^63 - 1, written in digits only, with `-` before it if negative |
| list of *X* | an array |
| set of *X* | an object with any names; each value is an *X* |
| any | whatever JSON can hold; numbers keep the text they are written with |

`null` stands for the empty value of any kind: no text, *no*, zero, an empty
list or set, an object with every member empty. A member that is missing is the
same as `null`. The one exception
is `ref`, where none is different from zero. A member of a wrong kind makes the
record unreadable. A member this document does not name is ignored, unless it
says otherwise.

An **activity record** has `"type": "activity-entry/v1"` and these members:

| Member | Kind |
| --- | --- |
| `type`, `time`, `decision`, `actor`, `who`, `task`, `tool`, `verb`, `resource`, `effect`, `reason` | text |
| `also` | list of objects with `resource` and `verb`, both text |
| `args` | set of any |
| `labels` | set of objects with `trust`, `source`, `kind` and `sensitivity`, all text |
| `payload` | list of text |
| `ref` | index, or none |
| `detail` | set of any |

A **receipt statement** has `"type": "ai-receipt/v1"` and these:

| Member | Kind |
| --- | --- |
| `type`, `time`, `log`, `task`, `who`, `request`, `ended` | text |
| `release` | object with `version`, `policy`, `egress` and `boot`, all text, and `model`, an object with `name` and `digest`, both text |
| `sources`, `outputs` | list of objects with `ref` and `digest`, both text |
| `approvals` | list of objects with `by`, `time` and `action`, all text, and `entry`, an index |
| `entries` | object with `first` and `last`, both an index, `count`, an integer, and `digest`, text |

**Times** are written `2026-12-05T05:46:32.450953Z`: exactly this form, with six
digits after the second, and a date and time that exist, from the year 1 on.
There is no second 60.

**A commitment** stands in for a value that the log does not copy. It is an
object with exactly two members: `$digest`, a digest, and `$bytes`, a number.
The digest is over the bytes of a text, or over the JSON of any other value. A
verifier meets only these other values: the digests of `null`, `[]` and `{}`,
which together with the digest of the empty text are the *digests of nothing*.

## 7. The rules

Go through the records in order. *i* is the record's index in the log. Each
sentence below that says **problem** or **warning** gives one finding, about
record *i* unless it says otherwise. The name of the rule follows in quotes.
The wording of a finding is free.

### What to keep track of

- **The start.** How many `started` records there have been.
- **Outside.** For a `person` and for the `system`: which pairs of tool and verb
  they may use outside a task. Nothing at first.
- **Tasks**, by id. For each: who it is for; the start it is under; the record
  at which its access ended, if it has; what its plan grants, if that can be
  read; when that runs out, if that can be read; the index and leaf hash of
  each of its activity records; its approvals; and whether it has a receipt.
- **Open records**, by index: records with the decision `needs_approval`,
  `approved` or `allowed` that a later record can answer. Each is *answered* or
  not yet.
- **The latest time** on an activity record.

### Before anything else

1. If the record is unreadable, or is not an object: **problem** "readable
   record".
2. If its type is `ai-receipt/v1`, go to [section 8](#8-receipts).
3. If its type is anything but `activity-entry/v1`, or it has none: **warning**
   "unknown record type".

In each of these cases, go on to the next record.

A type that is not a text counts as none. A record of one of the two known types
with a member of the wrong kind is unreadable.

### For every activity record

1. If the time is not in the form above: **problem** "readable record".
   Otherwise, if it is earlier than the latest time: **warning** "time moves
   forward". Either way a time in the right form becomes the latest time.
2. An argument *carries content* if its name is in `payload`, or if it has a
   label and that label is private or marks content. A label is private if
   `sensitivity` is `private`. It marks content if `trust` is anything but
   `trusted` and `kind` is anything but `sender`. For each argument that carries
   content and is not a commitment: **problem** "the log does not copy content".
3. If `task` names a task that is known, add the record to that task's records.

Then follow the part for its decision.

Two checks come up more than once.

**The task is live.** If the record has no `task`, this holds. Otherwise it
fails, with one finding, in the first of these cases that is true:

- the task is not known: **problem** "nothing happens outside a task's
  lifetime";
- its access has ended: **problem** "nothing happens outside a task's
  lifetime";
- it is under an earlier start: **problem** "a restart ends all access".

**The record answers** a record with a certain decision. This fails, with one
**problem** "every outcome answers an earlier record", if

- there is no `ref`;
- the record it names is not earlier than this one;
- the record it names is not an open record with that decision;
- that record is answered already; or
- `task`, `tool`, `verb` and `resource` are not all the same in the two.

If it holds, the earlier record is now answered.

### `started`

1. Count one more start.
2. **Outside** starts over, from `detail.direct`. That is a set of lists of
   objects, each with `tool` and `verb`, both text. The lists under `person` and
   under `system` count, and others mean nothing. If it is missing, or is of
   another form, or one of these objects has a member with another name, nothing
   is allowed outside a task.
3. `detail.resumed` is a list of objects, each with `task`, a text, and
   `waiting`, a list of integers. If it is there and not `null`, and it is of
   another form, or one of these objects has a member with another name:
   **problem** "readable record", and it counts as empty.
4. For each task in that list, in order:
   - If the task is not known, or its access has ended, or it is not under the
     start just before this one: **problem** "a restart ends all access", and on
     to the next.
   - Put the task under this start.
   - For each index in `waiting`: if it is not an open `needs_approval` record of
     this task that is not answered yet, **problem** "a restart ends all
     access". Otherwise it stays open.
5. For each open `allowed` record that is not answered: **warning**, about that
   record, "unfinished business".
6. Close every open record except the ones that step 4 keeps.

### `plan_approved`

1. If `who` is empty: **problem** "decisions by people carry a name".
2. If `task` is empty or already known: **problem** "nothing happens outside a
   task's lifetime", and stop here.
3. The task is now known, under the current start, for `who`. This is the first
   of its records.
4. `detail.scopes` is what the plan grants: a list, not empty, of objects with
   `resource`, a text, `verbs`, a list of text, `approval`, yes or no, and
   `constraints`, a set of lists of text. If it is not of this form, or one of
   these objects has a member with another name: **problem** "an action runs only
   inside a grant", and the grant cannot be read.
5. `detail.expires` is a time. If it is not one: **problem** "an action runs only
   inside a grant".

### `needs_approval`

If the task is not known, or the record has none: **problem** "nothing happens
outside a task's lifetime". Otherwise, if the task is live, the record is now
open.

### `approved` and `declined`

1. If `who` is empty or `actor` is not `person`: **problem** "decisions by people
   carry a name".
2. The record answers a `needs_approval` record.
3. For `declined`, that is all. For `approved`, stop here if the record has no
   task, or one that is not known.
4. Check that the task is live. If it is, and step 2 held:
   - the approval goes on the task's list, with this record's index, `who`,
     `time`, and as its action the verb, a space and the resource;
   - this record is now open;
   - if it does not *say the same* as the one it answers: **problem** "what ran is
     what was shown".

Two records say the same if `args`, `labels`, `also`, `payload` and `effect` are
the same in both, as far as section 6 reads them. If one of these five is empty,
that is the same as none. Numbers are the same if they are written the same. The
order counts in a list, and not in a set.

### `allowed`

1. Check that the task is live.
2. If there is a `ref`, the record answers an `approved` record. If that holds,
   the action *was approved*. If the record then does not say the same as the
   `needs_approval` record that the approval answered: **problem** "what ran is
   what was shown".
3. If `effect` is `send`:
   - if `actor` is `system`: **problem** "a named person approves every send";
   - otherwise, if `actor` is `person` and there is no `task`: **problem**
     "decisions by people carry a name" if `who` is empty;
   - otherwise, if the action was not approved: **problem** "a named person
     approves every send".
4. If `effect` is not `read`, `write` or `send`: **problem** "readable record".
5. For each label whose `trust` is not `trusted`: skip it unless its name is one
   of the *destination names*, or `effect` is `send` and the name is not in
   `payload`. If its `kind` is `sender` and the action was approved, it is fine.
   Otherwise: **problem** "content never chooses a destination".
6. If there is a `task`, and it is live:
   - if the record's time and the end of the grant are both readable, and the
     time is more than 60 seconds after the end: **problem** "nothing happens
     outside a task's lifetime";
   - if the grant can be read, check the action against it, as below.
7. If there is no `task`: if `actor` is neither `person` nor `system`, or the
   pair of `tool` and `verb` is not on that actor's **outside** list: **problem**
   "an action runs only inside a grant".
8. If the task is live, or there is none, the record is now open.

The destination names are `to`, `cc`, `bcc`, `recipient`, `recipients`,
`attendees`, `share_with`, `url`, `host`, `endpoint`, `webhook` and
`destination`.

#### An action against its grant

**A resource covers another** if the two are the same, or if both have the same
kind, which is the part before the first `:`, and, after taking every `/` off
the end of the first one's path, that path is empty or the second one's path
starts with it and a `/`.

**The arguments as far as they are known.** If `args` as a whole is a
commitment, nothing is known of them. Otherwise, leave out every argument that
is a commitment to one of the digests of nothing.

Take each scope of the grant that has the verb and whose resource covers the
record's. Look at each of its constraints, a name and a list of allowed texts:

- If nothing is known of the arguments, the constraint is *unclear*.
- If the argument is a commitment: the constraint holds if its digest is the
  digest of one of the allowed texts, and is unclear otherwise.
- If it is a text, a number, `true` or `false`, it holds if that is one of the
  allowed texts. A number, `true` and `false` count as they are written.
- If it is a list, it holds if the list is not empty and everything in it is a
  text, number, `true` or `false` that is one of the allowed texts.
- In every other case it does not hold, also if the argument is not there.

A scope with a constraint that does not hold is out. If a scope has a constraint
on a destination name, it closes the others: if any other destination name is
among the arguments that are known, has no constraint in this scope, and is not
`null`, `""` or `[]`, the scope is out too. A commitment is something other than
these three. Of the scopes that are left, those without an unclear
constraint are *sure*. If there are any, only they count. If there are none, the
unclear ones count.

1. If no scope counts: **problem** "an action runs only inside a grant".
2. If those that count are the unclear ones: **warning** "an action runs only
   inside a grant".
3. If scopes count, all of them have `approval`, and the action was not
   approved: **problem** "an action runs only inside a grant".
4. For each entry of `also`: if no scope without constraints has its verb and a
   resource that covers its resource, **problem** "an action runs only inside a
   grant".

### `executed` and `failed`

1. The record answers an `allowed` record.
2. If the task is known and its access has ended: **warning** "nothing happens
   outside a task's lifetime".

### `access_ended`

1. If the task is not known, or its access has ended already: **problem**
   "nothing happens outside a task's lifetime". Otherwise it ends here.
2. Close every open `needs_approval` record with the same `task` that is not
   answered.

### `delegated` and `note`

Check that the task is live.

### `denied`

Nothing more to check.

### Any other decision

**Warning** "unknown record type".

### At the end of the log

- For each open `approved` or `allowed` record that is not answered: **warning**,
  about that record, "unfinished business".
- For each task whose access has ended and that has no receipt: **warning**,
  about the record at which it ended, "unfinished business".

## 8. Receipts

### A receipt statement in a log

1. If it is unreadable: **problem** "readable record", and stop.
2. If its time is not in the form above: **problem** "readable record".
3. If its task is not known, or has a receipt already: **problem** "a receipt
   matches its task's records", and stop.

The task has a receipt now. Every further finding is a **problem** "a receipt
matches its task's records":

4. The task's access has not ended.
5. `log` is not the name of this log.
6. `who` is not who the task is for.
7. `entries` is not right. Take the task's records so far with an index of at
   most `entries.last`. `first` and `last` are the first and the last index,
   `count` is how many there are, and `digest` is the digest of their leaf
   hashes, one after another. With no records, the three numbers are zero.
8. The task's access has ended, and at a record after `entries.last`.
9. For each entry of `approvals`, one finding if any of these is true: its
   `entry` was in this list before; the task has no approval at that index; or
   `by`, `action` or `time` differ from that approval.
10. The list is shorter than the task's approvals, and shorter than 300.

### A receipt on its own

A receipt file is the statement, an empty line, and a
[proof](https://c2sp.org/tlog-proof):

```
<the statement>

c2sp.org/tlog-proof@v1
index <where the statement is in the log>
<a hash, in base64>
...

<a signed checkpoint>
```

The statement is what comes before the first empty line. It is one line with no
carriage return in it, is readable, and has the type `ai-receipt/v1`. The index
is in decimal digits without a leading zero. Between the first line of the proof
and the index there may be a line `extra <base64>`. It proves nothing. The
hashes are 32 bytes each, and an empty line ends them.

The check:

1. The signed checkpoint passes section 2 with the log's key, and section 3 if
   witnesses are named.
2. The hashes are the inclusion proof of
   [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162#section-2.1.3.2) for the
   statement's leaf hash at that index, in a tree with the checkpoint's number of
   records and its root.
3. The statement's `log` is the name in the checkpoint.

With the log at hand, check that too: sections 2 and 4 hold, section 3 if
witnesses are named, the record at that index is the statement, byte for byte,
and section 7 finds no problem about that record.
