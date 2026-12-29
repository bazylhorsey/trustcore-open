# Contributing

This is a small code base with one job: decide what an assistant may do, keep
a record of it, and let an outsider check both. A change is judged by whether
it makes that job more correct or easier to check.

**Found a way around a rule, or a log the verifier accepts when it should
not? Do not open an issue.** Report it privately. See [SECURITY.md](SECURITY.md).

## Before you write code

- **A fix, a test, a new attack case, a clearer sentence:** send it.
- **A change to a rule, a format or a public interface:** open an issue first
  and say what you want to change and why. These are the parts other people
  build on and check against, so they change slowly and on purpose.
- **A new dependency:** expect to be asked why. Everything outside the log
  itself and the language for office rules is the Go standard library. That is
  deliberate. Each dependency is more code someone has to read before they can
  trust the whole.

## Setting up

You need [Go](https://go.dev/dl/) 1.27 or newer and nothing else.

```sh
go test ./...     # everything
make check        # what CI runs: formatting, vet, the tests with the race
                  # detector, and that the verifier does not link the writer
make attacks      # the scripted attacks, one line each
make demo         # the demo, then the verifier on what it wrote
make fuzz         # twenty seconds of each fuzz target
```

Every `make` target is a plain `go` command. Read the [Makefile](Makefile) if
you would rather type them yourself.

The log writer builds on Linux and macOS. The verifier and everything it is
made of also build and are tested on Windows.

## What a change needs

- **A test that fails without it.** For a bug, the test comes first.
- **An attack case, if it changes what is allowed or refused.** Cases are data,
  one JSON file each, and they run against the real broker.
  [docs/injection-test-set.md](docs/injection-test-set.md) has the format and
  "Adding a case".
- **The threat model, if it changes what can be claimed.**
  [docs/threat-model.md](docs/threat-model.md) is part of the code. A rule that
  gets stronger or weaker without that document changing is a bug.
- **The format's document, if it touches a format.** Within a version, a format
  only changes in ways its document already allows. Each one says so under
  "Stability". Anything else is a new version, written alongside the old one.
- **Formatted, vetted code.** `make check` must pass.

Two things are easy to trip over:

- The verifier must not link the log writer or the broker. The verifier is
  worth something because it does not contain what it checks. `make check`
  fails if it ever does. What they share is the record formats and the fixed
  rules, and that list should not grow.
- What the verifier checks is written down in
  [docs/verification.md](docs/verification.md) and done a second time in
  [`crosscheck`](crosscheck/README.md). A change to it changes all three. Change
  the document first, and the Python file from the document, not from the Go
  code. The tests there need Python 3.9 or later, and are skipped without it.
- `logstore` is the only package that imports Tessera. Keep it that way.

## How we write

**Code.** Small, plain, readable in one sitting. This code is meant to be read
by people deciding whether to trust it, so the obvious version beats the clever
one. Messages that a person will read (reasons, problems, errors from the
verifier) are written for someone who is not a programmer.

**Words.** Say what the code does, and say what it does not. Do not write a
claim the code does not meet. In particular, nothing here makes an assistant
unable to leak, and no document should say so. The claim is the sentence at
the top of the threat model, and no more.

**Test data.** Made-up people, made-up offices, and addresses under `.example`.
No real names, no real documents, no customers, no keys.

**New files** start with the two lines every other file starts with:

```go
// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0
```

Add your name to [AUTHORS](AUTHORS) in the same change, if you would like it
there.

## Reporting a bug

Open an issue with the command you ran, what you expected, what happened, your
Go version and your operating system.

A log holds no message or document text, but it does hold names: people,
files, addresses. Look before you attach one to a public issue.

## Sign your work

Every commit must carry a sign-off line:

```
Signed-off-by: Dana Reyes <dana@harborstreet.example>
```

`git commit -s` adds it for you, from the name and address in your git
settings. Use a name you are known by and an address you can be reached at.

The line means you certify the Developer Certificate of Origin, which is in
the [DCO](DCO) file. In plain words: you wrote the change or otherwise have
the right to submit it under this project's license, and you understand that
the contribution and your sign-off are public and stay that way.

CI checks every commit in a pull request for the line. If you forgot,
`git commit --amend -s` fixes the last commit, and `git rebase --signoff main`
fixes a branch.

## License

Contributions are accepted under the [Apache License 2.0](LICENSE), the same
license the project is published under. You keep the copyright in what you
write. There is no contributor license agreement and no copyright assignment.

One consequence is intended. Because nobody holds all the rights, nobody can
move this code to a different license without the agreement of everyone who
contributed to it. This project will not be relicensed.

The license covers the code and not the name. See [TRADEMARK.md](TRADEMARK.md).

## How a change gets in

A maintainer reads every change. Expect questions about what happens when the
input is hostile, because that is what this code is for. Small changes that do
one thing are reviewed fastest.
