# Changelog

What changed in each release, written for someone deciding whether to update.
Releases are tags in this repository, and a release's date is the date of its
tag. Version numbers follow [semantic versioning](https://semver.org/). Before
1.0, a minor release (0.1 to 0.2) may change an interface.

A change to a format, or to what the rules allow or refuse, is always called
out under its own heading.

## 0.3.0

An approval screen, connectors for other systems, witnesses, office rules,
grants that can survive a restart, and a second checker for the log. Nothing
new is open to an agent until you turn it on. Two things are stricter at once:
the verifier checks more, and a path with a link in it can now be refused.

Keys, logs and configuration from 0.2.0 carry over. Update the copy of
`trustcore-verify` outside the box as well: this version checks more, and knows
the new details below. [docs/container.md](docs/container.md#update) says how to
update the container image.

### Changes to the log format and to what the verifier checks

- A `started` record may have two new details. `resumed` lists tasks that were
  picked up from before a restart, and `not_resumed` says why none were. They
  appear only when `resume` is turned on. **The 0.2.0 verifier does not know
  them** and reports a task that went on after a restart as a broken rule. Use
  this version to check such a log. Every other log checks as before.
- The verifier now reports an action that was allowed more than a minute after
  its grant ran out. No broker released so far writes one.
- The verifier reads records more strictly, so that a record cannot say one
  thing to it and another to other software. It now reports as unreadable: a
  name that is there twice in one object, bytes that are not text, anything
  after the record, and a time that is not in the form the log uses. A name in
  other capitals is another name. Until now the first four were let through or
  got a warning at most.
- It also reports a plan that does not say when its grant runs out; an effect,
  or a choice of which arguments carry content, that differs between what was
  shown, approved and run; a receipt that lists one approval twice, which could
  hide that another is missing; a receipt that stops before its task ended; and
  an empty log whose root is not that of an empty log.
- No broker released so far writes any of these. Logs and receipts by 0.1.0 and
  0.2.0 check as before.
- A limit in a plan is compared with a number, `true` or `false` as the log
  writes it, in the broker too. An object, a list within a list, or `null` in a
  list never matches one.

### A second checker

- `docs/verification.md`: the whole procedure for checking a log or a receipt,
  complete enough to write a verifier from.
- `crosscheck`: such a verifier, one Python file that uses none of this
  repository's code. Tests give it and `trustcore-verify` the same good and
  tampered logs and fail if they disagree. It found two mistakes in code that
  was new since 0.2.0; its README says which.

### The approval screen

- `trustcore-broker screen`: a page in your own browser that shows what is
  waiting and takes your answers, in place of typing `approve` and `decline`.
  It runs under your account, uses the same socket as the other commands, and
  gives the broker no new listener. It is served on a loopback address and
  shows nothing without a code printed in your terminal.
- `screen`: the page and its handler, as a package.
- What a person reads before deciding, on the page and in the terminal, now
  spells out characters that would not show up as themselves. So does
  everything `trustcore-verify` prints for people. Until now a file name could
  carry characters that hide or reorder text on some terminals. The log, and
  the output of `--raw` and `--json`, hold every name exactly as before.
- `/status` on the control socket also says who the caller is, why the grant
  was opened, when each request was made and whether it can be undone.
  `/approve` and `/decline` also return the log record of the outcome.

### Connectors

- `connector`: lets an agent use another system through a separate program, in
  any language. An administrator declares what each verb does. The program
  runs once per call in a sandbox (Landlock and seccomp) that holds it to the
  declaration: a read cannot write or reach outside, and only a send, which
  waits for a person, can reach an outside address. Needs Linux 6.2 or newer.
- The service: `connectors` in the configuration, `grant --use`, and one MCP
  tool for each verb. `approval_status` also returns what an approved call
  gave back.
- `broker.ContentError`: an error whose text came from somewhere else. The log
  keeps a digest of it.
- `examples/connector`: a connector in Python, including one verb that tries
  to escape. `docs/connectors.md` says what the sandbox does not do.

### Across a restart

- The service: `"resume": true` keeps the grant and its waiting requests
  across a restart or a power cut. It is off by default, and then a restart
  ends every grant, as before. The log decides what may be picked up, and
  records it.
- `broker.State`, `Config.State` and `Broker.Resumed` are the same thing for a
  program that uses the library.
- `audit.Log.RecordsFrom`, `logstore.Store.Size` and `Store.Settle`.

### Witnesses

- `trustcore-witness`: a program for someone outside the box to run. It
  countersigns a log's checkpoints as long as the log only grows, and refuses,
  and records, everything else. It speaks the published tlog-witness protocol,
  so it can be exchanged for another project's.
- `trustcore-verify log` and `receipt`: `--witness` insists on a
  countersignature. A history that was cut short or written again with the
  box's own key then fails.
- The service: `witnesses` in the configuration names who countersigns. A box
  whose witness is out of reach goes on, and says so. `trustcore-broker
  receipt` writes a receipt again once it can be countersigned. With `resume`
  on, a grant does not come back if a witness knows a later state of the log.
- A checkpoint may therefore carry more than one signature. The 0.2.0 verifier
  accepts such a log and ignores the others.
- `witness`, `audit.ParseWitnesses`, `audit.OtherSigners`,
  `logstore.Options.Witnesses`, `receipt.Receipt.Checkpoint` and `.Index`.
- `examples/witness` and `docs/witnesses.md`.

### Office rules

- An office can add rules of its own, in one file, in
  [Cedar](https://www.cedarpolicy.com). They can refuse a call or make it wait
  for a person, and nothing else. `docs/office-rules.md` has the language and
  some rules to start from.
- The service: `rules` in the configuration. `trustcore-broker rules` reads
  the file back, points out what looks like a mistake, and says what the rules
  would make of a call. The digest of the file is in the log and on receipts,
  in the `policy` field they always had.
- `officerules`, which adds a dependency: `cedar-go`. The verifier does not
  link it.
- `policy.Request` has `Who`, `Time` and `Also`.

### Changes to what the rules allow or refuse

- When a person approves an action, all rules are asked again, and one that
  refuses by now stops it.
- `hosttools`: a call on a path with a link in it is also a call on what the
  link leads to, and needs a grant for both. Until now a link inside a folder
  could lead a grant on one part of it to another part. The same goes for a
  name spelled in upper or lower case where the disk does not mind.
- A refused call that had no grant no longer tells the agent what else the
  call would have touched. The log still says it.
- `write_file` can now wait for a person, if a rule asks. The person is shown
  the whole text.

### Corrected

- The documentation said the verifier shares no code with the software that
  writes the log. It contains neither the log writer nor the broker, but it
  does share this repository's record formats and fixed rules with them. The
  documentation now says exactly that.

### A guide for Ollama and Open WebUI

- `deploy/ollama` and [docs/ollama.md](docs/ollama.md): run Trustcore Open
  beside an Ollama setup that is already working, with one command. Tested with
  Open WebUI and with ollmcp, a client for the terminal.

## 0.2.0

The broker as a service, a container image and a second example. No rule or
format changed, and a log written by 0.1.0 verifies as before.

### Container image

- A `Dockerfile` for one image holding `trustcore-broker`, `trustcore-verify`
  and the scripted session, on a small Alpine base, running as user 10001.
  `docker run --rm IMAGE` plays the session with no network.
- `deploy/container`: a Compose file that runs the service with no network, a
  read-only file system and no capabilities, and an example configuration.
- A workflow that builds and tries the image on every change, and publishes
  it to `ghcr.io/bazylhorsey/trustcore-open` for `linux/amd64` and
  `linux/arm64` when a release is tagged.
- In a container every approval is recorded under the container's one
  account. [docs/container.md](docs/container.md) says when that is
  acceptable and when to install on the host instead.

### The broker as a service

- `cmd/trustcore-broker`: runs the broker on one machine as a service, and is
  the command people use to talk to it: `init`, `serve`, `status`, `grant`,
  `pending`, `approve`, `decline`, `end`. The log and the signing key stay on
  disk. A grant lives in memory and ends with the service.
- `service`: the service as a package. People act through one local socket and
  agent software through another, so the account that asks for an export
  never needs access to the one that approves it. On Linux the person
  recorded is the account the kernel reports.
- MCP: six tools (`access_status`, `list_files`, `read_file`, `write_file`,
  `export_file`, `approval_status`) over stdio (`trustcore-broker mcp-stdio`)
  or HTTP on a loopback address behind a token. It works with any agent
  software that can call MCP tools. Tested against the official Python and
  TypeScript client libraries; not yet inside any particular agent product.
- `hosttools`: two real tools. `files` reads and writes inside folders an
  administrator named, and cannot leave them by `..`, an absolute path or a
  symbolic link. `transfer` copies a file to an outbound queue only after a
  person approves, and only if its SHA-256 still matches what they were shown.
- `key_command`: a hook to take the signing key from a program, for example
  one that unseals it, instead of from a file.
- With ordinary agent software one model both reads and decides, so the
  reader and planner split is not in force through the service. The service
  says so in the log at the start of each grant.
  [docs/broker-service.md](docs/broker-service.md) lists what still holds.
- `label`: `Store.Take` returns a value and forgets its handle. Nothing else
  in the library's existing packages changed, and no rule or format did.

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
