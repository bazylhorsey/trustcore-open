# Receipts

When a task ends, the broker writes a short statement of what the task did
into the activity log. A receipt is that statement together with a proof that
it is in the log. Anyone who holds the box's public key can check a receipt
offline, without access to the box, the log or the network.

A receipt carries digests and names, not content. It is meant to be handed to
someone: a client, an auditor, an insurer.

## Checking one

```sh
trustcore-verify receipt receipt.txt --key box.pub
```

```
Receipt       task task_ce2edee817772c9a, run for dana
Log           frontdesk.harborstreet.example/activity
Proof         valid: this statement is record 20 of the log, under a checkpoint of 21 records
              signed with the key you supplied (frontdesk.harborstreet.example/activity+d4d99bf4)
Written       2026-12-05 05:46:32 UTC, by the box's clock
Ended         The task finished
Software      0.1.0; model scripted-for-the-demo
Read          3 sources
Produced      1 output
Approvals     dana approved "send mail:send" at 2026-12-05 05:46:32 UTC (record 16)
Covers        17 activity records of the task, 1 to 19

This shows the box recorded this statement in its log and cannot quietly change or drop it.
It does not by itself show that the statement is true. To check it against the
task's own records, add --log <directory>.

OK
```

With the log at hand, add `--log <directory>`. The verifier then also checks
that the statement is, byte for byte, the record at that place in the log, and
that the task's records are the ones the statement commits to.

`--json` prints the result, including the full lists of sources, outputs and
approvals, for other programs.

## What a receipt shows, and what it does not

A valid receipt shows that the box committed to this statement: it is in the
signed log, at a known place, and cannot later be changed or dropped without
anyone who checks noticing.

Checked against the log, it also shows that the statement matches the task's
own records: the same person, the same approvals, exactly those records.

Neither shows that the statement is true. A receipt is the box's account of
what happened. Until [attested boot](attested-boot.md) is in place, the
software and model named on it are what the box said about itself.
[threat-model.md](threat-model.md) goes into this.

## The file

A receipt file is plain text: the statement on the first line, an empty line,
then the proof.

```
{"type":"ai-receipt/v1","time":"2026-12-05T05:46:32.466063Z","log":"frontdesk.harborstreet.example/activity", ...}

c2sp.org/tlog-proof@v1
index 20
dY/nMxydQD+dpoz4xy08EIyg+iV5f3agoikN+UUBHy4=
rdOBbD8dJ2FNwuFcGnXEHEM7ov70IJkhGbniaWc6Tno=

frontdesk.harborstreet.example/activity
21
IS9/5pOK0Q0WYBCT9V1u3Awt7gKAn2otlm1XZ1Hhs7I=

— frontdesk.harborstreet.example/activity 1Nmb9HhisI+dxqrn0R3owLJrZDt3fe1L3aM0HxKRjkIe9yT6ojNWKeoo7iY0W8OYmzM+WjV1yGN06mwl0f2WGnUrcgs=
```

The proof is in the published [tlog-proof](https://c2sp.org/tlog-proof)
format: the statement's place in the log, the hashes that connect it to the
root, and the signed checkpoint the root comes from. It is a standard
inclusion proof, and software that knows nothing about this project can check
it.

## The statement

Shown here on several lines. In the log and in a receipt file it is one line.

```json
{
  "type": "ai-receipt/v1",
  "time": "2026-12-05T05:46:32.466063Z",
  "log": "frontdesk.harborstreet.example/activity",
  "task": "task_ce2edee817772c9a",
  "who": "dana",
  "request": "sha256:cf9486cc8db2718f61f75a5291ef1b22648651adb63c10813d8c35db416cc751",
  "ended": "The task finished",
  "release": {"version": "0.1.0", "model": {"name": "scripted-for-the-demo"}},
  "sources": [
    {"ref": "mail:inbox/m2", "digest": "sha256:ce88138abe0f24b7f8d69dc2890cf2663b51cb13d1b6f5c8ff344aba0c2cca07"},
    {"ref": "files:/Notes/acme.md", "digest": "sha256:f574fa693b7679ace58afa204e702ed54e20b13bc097f883662ce7c8e244c29b"},
    {"ref": "mail:inbox/m1", "digest": "sha256:076ae986d51e96f29fbe2d8425d0f0756de3c9e2a8a700fac06e81f779c2f1dc"}
  ],
  "outputs": [
    {"ref": "mail:send", "digest": "sha256:b73d6f60390ca97a880e50c40802f0baeeabd8b38c03265f88a6d95798226531"}
  ],
  "approvals": [
    {"by": "dana", "time": "2026-12-05T05:46:32.454116Z", "entry": 16, "action": "send mail:send"}
  ],
  "entries": {"first": 1, "last": 19, "count": 17,
              "digest": "sha256:9f04205524e3607975766d7fcf30022fbabf9425467dd8b2c484d757bcc53a4e"}
}
```

| Field | Meaning |
| --- | --- |
| `type` | `ai-receipt/v1` |
| `time` | When the statement was written, by the box's clock. |
| `log` | The name of the log the statement is in. It must match the checkpoint in the proof. |
| `task` | The task's id. |
| `who` | The person who approved the plan, and for whom the task ran. |
| `request` | A digest of the person's request, in their own words. The words are not in the receipt or the log. |
| `ended` | Why the task ended: it finished, its grant expired, or the reason the application gave. |
| `release` | What the box reported it was running. See below. |
| `sources` | What the task read, as reported by the tools: a name and a digest each. |
| `outputs` | What the task produced: a draft, a file, an email that was sent. |
| `approvals` | Every yes from a person: who, when, which log record, and what was approved. |
| `entries` | A commitment to every activity record of the task. See below. |

### `release`

| Field | Meaning |
| --- | --- |
| `version` | The software release on the box. |
| `model` | The model in use: a name and, if the box supplies it, a digest of the weights as loaded. |
| `policy` | The digest of the [office's own rules](office-rules.md) in force, if there are any. The built-in rules belong to `version`. |
| `egress` | The digest of the [egress manifest](egress-manifest.md) in force, if the box supplies one. |
| `boot` | A digest of the measured boot state. Empty until attested boot exists. |

The broker copies these from its configuration (`broker.Config.Release`). In
this release nothing checks them.

### `entries`

`entries` ties the receipt to the task's records. `first` and `last` are the
indexes of the task's first and last activity record, `count` is how many
there are, and `digest` is the SHA-256 of their leaf hashes, one after another
in log order. A record's leaf hash is the SHA-256 of a zero byte followed by
the record's bytes, as in [RFC 6962](https://www.rfc-editor.org/rfc/rfc6962).

Given the log, a verifier collects the records that carry the task's id up to
`last`, recomputes the digest, and compares. One record added, removed or
altered and it no longer matches.

### Limits

A receipt lists at most 300 sources, 300 outputs and 300 approvals. If the
statement would still be too large for one log record, the lists of sources
and outputs are left off. The commitment in `entries` is always there, and it
covers every record of the task whatever the lists say.

## Names on a receipt

A source's `ref` is a name: a path, a message id. Names can be sensitive, and
a receipt is meant to leave the office.

Whether a name appears is decided by the tool at the moment the action runs:
a tool may report a source by digest alone. It cannot be decided afterwards.
A receipt has to match the log byte for byte, so a name cannot be blacked out
of one later. If receipts will go to people who should not see file names,
have the tools leave `ref` empty.

Disclosing some lines of a receipt and not others is on the roadmap. It needs
salted commitments, and v0.1 does not have them.

## Making one

```go
index, err := b.EndTask(ctx, taskID, "")   // revokes the grant, writes the statement
rc, err := store.Receipt(ctx, index)        // the statement and its proof
err = os.WriteFile("receipt.txt", rc.Marshal(), 0o600)
```

- `EndTask` returns the place of the statement in the log. `Store.Receipt`
  waits until a signed checkpoint covers it, which takes up to the checkpoint
  interval (one second by default).
- A task whose grant runs out is ended by the broker itself, and gets a
  receipt like any other. The one case with no receipt is a task cut short
  by a restart of the broker: the log shows the restart, and the verifier
  treats everything from before it as closed.
- The proof is against the checkpoint that was current when the receipt was
  made. Calling `Store.Receipt` again later gives the same statement with a
  proof against a newer checkpoint. Both are valid.
- `receipt.Parse` reads a file back, and `Receipt.Verify` checks it against a
  key. The [`receipt`](../receipt) package does not depend on the code that
  writes the log.

## Stability

`ai-receipt/v1` may gain fields. A reader should ignore fields it does not
know. A change to the meaning of an existing field will be a new type.
