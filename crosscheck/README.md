# A second checker

`trustcore_check.py` checks an activity log or a receipt, like
`trustcore-verify` does, and uses none of the code in this repository. It is
one Python file that needs Python 3.9 or later and nothing else: the signature
check, the tree, the reading of records and the rules are all in it. It was
written from [docs/verification.md](../docs/verification.md).

```sh
python3 crosscheck/trustcore_check.py log     <directory> --key box.pub
python3 crosscheck/trustcore_check.py receipt receipt.txt --key box.pub --log <directory>
```

`--witness` and `--json` work as they do in `trustcore-verify`. `log` also takes
`--since <file>`, an older checkpoint that the log has to continue. The exit
status is 0 if everything checked out, 1 if something did not, and 2 if the
command could not run.

## Why there are two

`trustcore-verify` contains neither the log writer nor the broker. But it does
share packages with them: the ones that define a record, a receipt, a label and
a grant, and the fixed rules. That keeps the rule that is enforced and the rule
that is checked from drifting apart. It also means that a mistake in one of
those packages is in both, and neither would notice.

So the same procedure is here a second time, without those packages. The tests
in this directory give both checkers the same input and fail if they disagree
on whether it is good, on which record breaks which rule, or on a count:

- a log with everything a broker records, made by a real broker;
- hundreds of versions of it that no honest broker writes, changed at random;
- changes that each go straight at one step of the procedure;
- log directories with a file missing, damaged or grown;
- checkpoints, countersignatures and receipts with one thing wrong each.

`go test ./crosscheck` takes a few seconds. To try many more:

```sh
go test ./crosscheck -run BadLogs -rounds 50000 -seed 7 -timeout 60m
```

## What it found

Two mistakes in `trustcore-verify`, on the day it was written:

- A plan that says its grant ran out in the year 1 was taken for a plan with no
  end, and later actions under it were not reported.
- When the list of tasks that a restart picks up could be read only in part, the
  part that could be read was used.

An honest broker writes neither, and neither mistake was in a release. Both are
corrected, and there is a test for each. Writing the document turned up more,
which the [changelog](../CHANGELOG.md) lists.

## What it is not

It is not an audit, and it was not written by somebody else. The people who
wrote the first checker wrote the document and the second checker too. A slip in
the code of one is likely to show up here. A wrong idea about what should be
checked is in the document, and so in both. If you write a third one from the
document and it disagrees, please [open an issue](../CONTRIBUTING.md#reporting-a-bug).

It reads the whole log into memory and is slow. For everyday use there is
`trustcore-verify`. It does not know keys of the kind ML-DSA-44, which
`trustcore-verify` accepts and no box makes today.
