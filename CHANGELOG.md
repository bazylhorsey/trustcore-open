# Changelog

What changed in each release, written for someone deciding whether to update.
Releases are tags in this repository, and a release's date is the date of its
tag. Version numbers follow [semantic versioning](https://semver.org/). Before
1.0, a minor release (0.1 to 0.2) may change an interface.

A change to a format, or to what the rules allow or refuse, is always called
out under its own heading.

## Unreleased

- `examples/airgap`: a second example. An agent on a pretend air-gapped
  analysis machine asks to export a results file, a person approves or
  declines, and the log, the receipt and the exported file are checked from
  outside. No change to the library or to any format.

## 0.1.0

The first release. A library and a command-line verifier.

### The rules

- `broker`: the one door every agent action goes through. Tasks start from a
  plan a named person approved, every call is checked against the task's grant
  and the rules, sends wait for a person, and each decision is written to the
  log before the action runs.
- `policy`: the three fixed rules. An action runs only inside a grant. Content
  never chooses where things go. Anything that leaves the office waits for a
  named person. An office can add rules of its own, and they can only tighten.
- `token`: per-task grants as HMAC-SHA256 tokens. A sub-agent can be given a
  narrower token and never a wider one.
- `label`: where each value came from, and the sealed handles that keep
  content away from the agent that plans.
- `quarantine`: the fixed form a reader's report is forced into before a
  planner sees it, and a few early-warning patterns that decide nothing.

### The record

- `journal`: the activity record, `activity-entry/v1`. It names what was
  touched and where things went. Content appears only as SHA-256 digests.
- `logstore`: the log on disk as a tile-based transparency log with signed
  checkpoints, written with Tessera.
- `receipt`: what a task leaves behind, `ai-receipt/v1`, with a standard
  inclusion proof. Checkable offline with the box's public key.
- `audit`: reads a log with torchwood and `golang.org/x/mod`, checks every
  record against the signed checkpoint, and replays the log against the rules.
  That includes re-checking each action against the plan that was approved
  for it.

### The verifier

- `trustcore-verify log` checks a whole log and can remember its state, so a
  later check also shows that nothing was removed or rewritten.
- `trustcore-verify records` lists the records of a log in plain words, or
  exactly as written.
- `trustcore-verify receipt` checks one receipt, alone or against its log.
- `trustcore-verify egress` checks an egress manifest and lists every place
  the box may connect to.
- The verifier does not link the code that writes the log. It builds for
  Linux, macOS and Windows.

### Formats

- `activity-entry/v1`: [docs/activity-log.md](docs/activity-log.md)
- `ai-receipt/v1`: [docs/receipts.md](docs/receipts.md)
- `egress-manifest/v1`, with a JSON Schema:
  [docs/egress-manifest.md](docs/egress-manifest.md)
- `boot-policy/v1`, a draft: [docs/attested-boot.md](docs/attested-boot.md)

### Tests and examples

- `injection`: 30 scripted attacks as data, each run against the real broker.
  The format is documented so another implementation can run the same cases.
- `simoffice`: a pretend office (mail, files, calendar, web) for tests.
- `examples/demo`: a poisoned email, a hijacked assistant, and the log and
  receipt that result. `examples/attacks` runs the test set.

### Not in this release

- Attested boot is a design and a set of types. Nothing here measures a boot
  or checks one.
- The broker is a library with its working state in memory. Restarting it ends
  every task.
- Nobody outside the box countersigns the log.
- The egress manifest is a format and a checker. Nothing here enforces it on
  the network.

The [threat model](docs/threat-model.md) has the full list.
