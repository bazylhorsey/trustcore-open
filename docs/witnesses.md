# Witnesses

A witness is a small program that runs somewhere the box cannot reach into,
such as the IT provider's own server. It remembers how far a box's log had
got, and signs the log's next checkpoint only if it continues from there.
`trustcore-verify --witness` then insists on that signature.

## Why

The box signs its own log. That shows who wrote it. It does not show that the
history in it is the only one, because whoever has the box also has its key.
With both they can:

- put back last week's copy of the disk, and with it a log that has never
  heard of this week;
- write the history again without the part they would rather not have in it;
- show the auditor one log and the client another.

Each of those is a perfectly valid log, with a valid signature, that breaks no
rule. A witness is a second party that has to agree, and it never agrees to
two histories.

The other defense is `trustcore-verify log --remember`, which compares a log
with a checkpoint you kept. It needs no server, and it covers only you, back
to your last check. A witness covers everyone who has its public key, within a
second or so of each new record.

To watch all of this happen on one machine, run `sh examples/witness/try.sh`.

## Set one up

On a machine that is **not** the box, and not administered by the same person
if you can arrange that:

```sh
trustcore-witness init --name witness.it-provider.example
```

`init` creates `/var/lib/trustcore-witness` (or the directory given with
`--dir`) with a key of its own, and prints two lines for the box:

```
witness outside witness.it-provider.example+092d58ca+BPdshq8f/zqjHEsMimdCWBxvzSH0F1cCm6TDgWN+9MrH http://ADDRESS:8770
quorum outside
```

Put them in a file on the box, with the address the witness can be reached at,
and name that file in the box's `config.json`:

```json
"witnesses": "/etc/trustcore/witnesses.txt"
```

Then tell the witness about the box, with the box's public key, and start it:

```sh
trustcore-witness add box.pub
trustcore-witness serve --listen 10.0.4.2:8770
```

`add` works while the witness runs, and one witness can serve any number of
boxes. Restart the box's service. `trustcore-broker status` now shows a line
such as

```
witness.it-provider.example countersigned the log at 312 records on 2026-12-29 05:38:13 UTC
```

If the box has an [egress manifest](egress-manifest.md), the witness has to be
on it, or the service refuses to start. It carries metadata, is started by the
box, and needs no approval each time.

## Check with it

```sh
trustcore-verify log ./log --key box.pub --witness witness.pub
trustcore-verify receipt task_08e71a8d7edd55c0.txt --key box.pub --witness witness.pub
```

```
Countersigned by witness.it-provider.example at 2026-12-29 05:38:14 UTC, by its own clock
```

Without the countersignature the result is FAILED, whatever else the log
says. `--witness` can be repeated, and then every witness named must have
signed. It also takes the same kind of file the box uses, for "any two of
these three":

```
witness provider witness.it-provider.example+092d58ca+BPds... http://10.0.4.2:8770
witness client   witness.client.example+5b1e07aa+BM3k...      https://witness.client.example
witness auditor  witness.auditor.example+77ab0912+BCx9...     https://witness.auditor.example
group  most 2 provider client auditor
quorum most
```

Get `witness.pub` from whoever runs the witness, not from the box. A box that
lies could hand out the key of a witness it runs itself.

**Look at the time.** Someone who puts back an old copy of the disk also puts
back a checkpoint the witness really did sign, back then. The signature is
good and its date gives it away: a box that is running has its log
countersigned at least once a minute, even when nothing happens.

## Watch it

```sh
trustcore-witness status
```

lists every log, how many records it had when it was last countersigned, and
when. A log the witness refused is marked, with the reason, and the exit status
is 1, so it can be run from whatever watches your servers. A box that has not
been heard from for a while is switched off, cut off, or no longer asking.

A refusal is one of these:

| The witness says | It means |
| --- | --- |
| it offered 40 records after 312 had been countersigned | Records are gone or an old copy was put back. It can also be someone replaying an old checkpoint at the witness, which does no harm and clears when the box is next countersigned. |
| records that do not continue the ones countersigned before | Something that was already in the log was changed. |
| it signed two different logs of the same length | The box's key signed two histories. Both checkpoints are kept in a file as evidence. They prove it to anyone who has the box's public key, whether or not they trust the witness. |

There is no command to make a witness forget. A log that was refused stays
refused, and a box that was set up again needs a new name for its log
(`trustcore-broker init --origin`) and a new line at the witness.

## When a witness is out of reach

The box keeps working. Each new checkpoint waits up to five seconds for its
countersignatures and is then published without them. `trustcore-broker status`
and the approval screen say so and why, and a receipt that was written in that
time says so when the grant ends. The next checkpoint after the witness is
back is countersigned and covers everything before it. To get an older receipt
countersigned as well:

```sh
trustcore-broker receipt task_08e71a8d7edd55c0
```

It is the reader who insists on a countersignature. That is why the box does
not have to stop to be held to it.

One thing does depend on the witness. If the service is set to
[pick a grant up after a restart](broker-service.md#across-a-restart) and a
witness that can be reached knows a later state of the log, the grant is not
picked up.

## What a witness learns

The log's name, how many records it has, one hash, and when it grew. That is
enough to see how busy a box is and at what hours. No record, and nothing from
one, is sent.

The exchange is signed on both sides, so plain HTTP between them can be read
but not forged. Use HTTPS, through a reverse proxy in front of the witness, if
the times and counts should stay private on the way. The box goes to the
addresses in its file and nowhere else. It follows no redirect and uses no
proxy.

## What it does not do

- **It does not check what the records say.** A witness sees hashes. A box
  that logs a lie gets the lie countersigned, and can then not take it back.
- **It vouches for nothing from before it first saw the log.** Add a box on
  the day it is installed.
- **It has to be somebody else.** A witness on the same machine, or run by the
  person you are worried about, adds nothing. Two witnesses run by two parties
  are better than one.
- **It cannot make a box ask.** One that stops asking is found by whoever
  looks at the witness's status or insists on a recent countersignature.
- **Its memory is the point.** If its directory is lost, or put back from a
  backup, it no longer knows how far each log had got, and could be shown a
  second history from that point on. Whoever still has a newer countersigned
  checkpoint can catch that.

## Other witnesses, other logs

The two sides speak a published protocol
([tlog-witness](https://c2sp.org/tlog-witness)), and the countersignatures are
in a published format ([tlog-cosignature](https://c2sp.org/tlog-cosignature)).
The box side is tested against this witness in every run of the tests. It was
also tried by hand against
[litewitness](https://pkg.go.dev/filippo.io/torchwood/cmd/litewitness) 0.10.0,
which is another project's, and worked unchanged. This witness signs with
Ed25519. `trustcore-verify` also accepts witnesses whose key is ML-DSA-44.

Public witnesses exist too. Using one publishes your log's name and size to
whoever runs it.

In Go, [`witness`](../witness) is the witness as an `http.Handler`,
`logstore.Options.Witnesses` is the box side, and `audit.ParseWitnesses`
checks.
