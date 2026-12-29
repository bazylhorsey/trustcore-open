# Example: a witness

```sh
sh examples/witness/try.sh
```

Run it from the root of the repository, on Linux or macOS, with Go.

1. An IT provider sets up a witness. A box is told to have its log
   countersigned there.
2. On Monday and on Tuesday somebody opens the box's files to an agent. An
   auditor checks the log and finds both days, countersigned.
3. On Wednesday somebody with full control of the box, including its signing
   key, puts Monday's disk back and carries on.
4. The log that results is valid in every way the box can make it valid.
   `trustcore-verify` says OK. With `--witness` it says FAILED, and the
   witness has the refusal on record.

Everything runs on one machine here. In real use the witness runs somewhere
the box cannot reach into. [docs/witnesses.md](../../docs/witnesses.md)
explains how to set one up and what it does not do.
