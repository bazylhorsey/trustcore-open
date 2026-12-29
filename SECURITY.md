# Security

This code exists to hold a line. If you have found a way across it, we want to
hear about it before anyone else does.

## Reporting a vulnerability

Report it privately, through this repository on GitHub: open the **Security**
tab and choose **Report a vulnerability**. That starts a conversation only you
and the maintainers can see.

Please do not open a public issue or a pull request for anything that could be
used against a system someone is running.

It helps to include:

- What you did, as steps, a failing test, or an attack case in the format of
  [`injection/cases`](injection/cases). A case that fails is the best report
  there is.
- What you expected the code to do, and what it did.
- The version or the commit.
- How you would like to be credited, if at all.

## What happens next

1. A person answers. We aim to do that within five working days.
2. We confirm the problem, or tell you why we think it is not one.
3. We agree a date with you to make it public. By default that is the day a
   fix is released, and no later than 90 days after your report.
4. The fix ships with a test that fails without it, an entry in the
   [changelog](CHANGELOG.md), and credit to you unless you would rather not.

There is no bounty program.

## What counts

Anything that makes one of these statements false:

- An agent's action runs only if the plan a person approved covers it.
- A value that came from content never decides where something goes.
- Nothing leaves the office until a named person has approved that exact
  action, and what runs is what they were shown.
- A connector reaches only the files and addresses its declaration gives it,
  and only a verb declared as a send reaches an address outside the office.
- A token cannot be forged or widened, and stops working when its task ends.
- A sealed handle opens only for the task it was given to. What the broker
  returns for an agent carries content only as handles, and a reader's report
  reaches a planner only in its fixed form.
- The log and receipts do not copy the text of messages, documents or pages.
- A log that was changed or reordered does not pass the verifier. Neither does
  one that was cut short or rewritten, for anyone who kept a checkpoint from
  before.
- A receipt that passes the verifier is a statement the box signed into its
  log, unchanged.
- A log whose own records show a broken rule does not replay as clean.
- The verifier does not crash on a hostile log, receipt or manifest. It is
  meant to read files from boxes that may have been taken over.

One more, and we mean it: **a claim in the documentation that the code does
not meet.** We treat that as a vulnerability and not as a typo.

## What is already known

The limits of this release are written down, in the
[threat model](docs/threat-model.md) under "Known gaps, in one place" and in
the [README](README.md) under "What this release does not do". Among them: the
broker keeps its state in memory and trusts the application that embeds it,
a log that nobody outside countersigns can be rolled back, attested boot is a
design, a person can approve something they should not, approval requests are not
limited, and a digest in the log does not hide a short or guessable value.

Those do not need a private report. If you can show that one of them is worse
than described, that does.

## Supported versions

Fixes go into the latest release. Before 1.0, earlier releases do not get them.

## Testing

This is a library and a command-line tool. Test your own copy on your own
machine. Do not test against a system someone else runs without their
permission.

## Problems in what this builds on

A vulnerability in [Tessera](https://github.com/transparency-dev/tessera),
[torchwood](https://pkg.go.dev/filippo.io/torchwood), `golang.org/x/mod` or Go
itself belongs with that project first. Tell us as well if it changes what
this code can promise.
