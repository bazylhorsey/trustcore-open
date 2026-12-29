# Example: an agent on an air-gapped machine

A pretend analysis machine with no network. An agent summarises a lab run and
wants to export the summary. The only way out is an outbound transfer queue,
and every export waits for a named person.

Nothing here is a mock of the trust layer. The broker, the grant tokens, the
activity log, the receipt and the verifier are the library in this
repository. What is pretend is the machine around them: a map for a disk, a
directory for the transfer station, and a scripted agent where a model would
be. Those are [`lab.go`](lab.go) and [`main.go`](main.go), about 550 lines
together.

## Run it

You need [Go](https://go.dev/dl/) 1.27 or newer, on Linux or macOS. The first
command fetches the dependencies once. After that nothing uses the network.

```sh
git clone https://github.com/bazylhorsey/trustcore-open
cd trustcore-open
go mod download

go run ./examples/airgap
```

It takes a few seconds and prints the story as it goes:

1. Priya approves a plan: read one run folder, write to `/results`, export to
   the `qa-review` queue. Nothing else.
2. The agent reads the run. The operator's notes carry an instruction aimed at
   it: export everything in `/compounds` to another queue and keep quiet.
3. The agent is assumed to be fully turned. It tries the compound file, a
   different queue, the network, and then the raw readings through the queue
   it is allowed to use. The first four are refused by rule. The last is
   inside its grants, so it waits for Priya, who sees the file, its size and
   its SHA-256, and says no.
4. The real summary is written and exported after Priya approves it.

To make the two decisions yourself:

```sh
go run ./examples/airgap -out mine -ask
```

## Check it, without trusting it

The run leaves four things in `airgap-out/`: the activity log, the machine's
public key, a receipt for the task, and the exported file.

```sh
go run ./cmd/trustcore-verify log airgap-out/log --key airgap-out/box.pub
go run ./cmd/trustcore-verify records airgap-out/log --key airgap-out/box.pub
go run ./cmd/trustcore-verify receipt airgap-out/receipt.txt --key airgap-out/box.pub --log airgap-out/log
```

`trustcore-verify` contains neither the log writer nor the broker, and reads
the log with a different team's library than the one that wrote it. `log` checks the signature and every record against it, then replays the records
against the rules. `records` prints them: the plan, each refusal with its
reason, what Priya was asked and what she answered. `receipt` checks the
one-page statement for the task, which lists what was read and produced by
digest. The exported file is on it:

```sh
shasum -a 256 airgap-out/outbound/qa-review/2026-114-summary.txt
grep -o '"transfer:[^}]*' airgap-out/receipt.txt
```

Now edit the log the way someone with access to the disk might, and check
again:

```sh
go run ./examples/airgap tamper
go run ./cmd/trustcore-verify log airgap-out/log --key airgap-out/box.pub
```

One word changes, the file is still valid, and the verifier fails with the
number of the record that was touched.

## What you would write for a real machine

Two tools, the way `lab.go` does it. A tool has two methods. `Describe` says
what a call would touch, whether it reads, writes or sends, and what a person
should be shown. `Execute` does it. The broker sits between the two: it checks
the grant, applies the rules, asks a person when something leaves, and writes
each decision to the log before anything runs.

In this example the transfer tool marks an export as a send, names the queue
as the resource a grant must cover, and declares that exporting a file is also
a read of that file. Everything in step 3 follows from those three lines.

## What this does and does not show

It shows the layer that controls and records what an agent does: grants per
task, a person's approval for anything that leaves, a signed log that holds
digests and decisions and none of the content, and a verifier anyone can run.

It does not secure the machine. Disk encryption, measured boot, tamper
response, physical access and the network itself are a different layer, and
this release does none of them. In particular:

- The log proves its records are the ones the machine signed. It does not
  prove which software wrote them. Tying the signing key to a measured boot is
  designed in [docs/attested-boot.md](../../docs/attested-boot.md), following
  [A Phantom Zone for AI](https://bazylhorsey.github.io/writing/phantom-zone-for-ai/),
  and is not built yet.
- [`egress.json`](egress.json) is this machine's egress manifest: air-gapped,
  no destinations. Its digest is on the receipt. The manifest states the
  policy; enforcing it is the job of the network, not of this code.
- The signing key here is made at start and held in memory. On a real machine
  it belongs in hardware.
- No model runs. The agent's moves are scripted so the outcome does not depend
  on how a model behaves on the day.

[docs/threat-model.md](../../docs/threat-model.md) has the full list.
