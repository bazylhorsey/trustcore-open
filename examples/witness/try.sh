#!/bin/sh
# Copyright 2026 The Trustcore Authors
# SPDX-License-Identifier: Apache-2.0
#
# Try a witness: a box's log is countersigned from outside, then someone with
# full control of the box, and its signing key, takes a day out of history.
#
# Run it from the root of the repository, on Linux or macOS, with Go:
#
#     sh examples/witness/try.sh
#
# Everything runs on this machine, in a throwaway directory under /tmp. In
# real use the witness runs somewhere else. That is the whole point of it.
set -eu

work=$(mktemp -d /tmp/trustcore-try.XXXXXX)
export TRUSTCORE_DIR="$work/box" TRUSTCORE_WITNESS_DIR="$work/witness"
box_pid=""; witness_pid=""
stop() { kill "$1" 2>/dev/null || true; wait "$1" 2>/dev/null || true; }
cleanup() { for p in $box_pid $witness_pid; do stop "$p"; done; }
trap cleanup EXIT

say() { printf '\n== %s\n' "$*"; }
run() { printf '$ %s\n' "$*"; "$@"; }
until_true() { i=0; until "$@" >/dev/null 2>&1; do i=$((i+1)); [ $i -gt 80 ] && { echo "gave up waiting for: $*"; exit 1; }; sleep 0.1; done; }
fails() { printf '$ %s\n' "$*"; if "$@"; then echo "this should have failed"; exit 1; fi; }
box_up() { trustcore-broker serve > "$work/box.out" 2>&1 & box_pid=$!; until_true trustcore-broker status; }
box_down() { stop "$box_pid"; box_pid=""; }

say "Build the three commands"
for c in broker verify witness; do go build -o "$work/bin/trustcore-$c" "./cmd/trustcore-$c"; done
PATH="$work/bin:$PATH"

say "The IT provider sets up a witness on a machine of their own"
run trustcore-witness init --name witness.it-provider.example
trustcore-witness serve --listen 127.0.0.1:0 > "$work/witness.out" 2>&1 &
witness_pid=$!
until_true grep -q "answering on" "$work/witness.out"
address=$(sed -n 's/.* answering on \([0-9.:]*[0-9]\)\..*/\1/p' "$work/witness.out")

say "The box is told where the witness is, and the witness is told about the box"
trustcore-broker init --origin frontdesk.office.example/activity > /dev/null
mkdir -p "$work/files"; echo "Ordinary notes." > "$work/files/notes.txt"
cat > "$work/witnesses.txt" <<TEXT
witness outside $(cat "$TRUSTCORE_WITNESS_DIR/witness.pub") http://$address
quorum outside
TEXT
run cat "$work/witnesses.txt"
cat > "$TRUSTCORE_DIR/config.json" <<JSON
{
  "origin": "frontdesk.office.example/activity",
  "folders": [{"name": "files", "path": "$work/files"}],
  "queues": [],
  "witnesses": "$work/witnesses.txt"
}
JSON
run trustcore-witness add "$TRUSTCORE_DIR/box.pub"
# An auditor keeps both public keys. Neither came through the other's hands.
mkdir "$work/auditor"; cp "$TRUSTCORE_DIR/box.pub" "$TRUSTCORE_WITNESS_DIR/witness.pub" "$work/auditor/"

say "Monday: somebody opens the files to an agent, and closes them again"
box_up
trustcore-broker grant --read files --why "Monday's notes" > /dev/null
trustcore-broker end > /dev/null
box_down
cp -Rp "$TRUSTCORE_DIR" "$work/monday"

say "Tuesday: somebody opens them again, for something they will regret"
box_up
run trustcore-broker grant --read files --why "Something to regret" --for 5
trustcore-broker end > /dev/null
run trustcore-broker status
box_down

say "The auditor checks the log, and insists on the countersignature"
run trustcore-verify log "$TRUSTCORE_DIR/log" --key "$work/auditor/box.pub" --witness "$work/auditor/witness.pub"

say "Wednesday: they put Monday's disk back and carry on as if Tuesday never was"
rm -rf "$TRUSTCORE_DIR"; cp -Rp "$work/monday" "$TRUSTCORE_DIR"
box_up
trustcore-broker grant --read files --why "Wednesday's notes" > /dev/null
trustcore-broker end > /dev/null

say "It is a perfect log. The box signed it, and no rule was broken"
run trustcore-verify log "$TRUSTCORE_DIR/log" --key "$work/auditor/box.pub"

say "But the witness remembers Tuesday, and would not sign it"
fails trustcore-verify log "$TRUSTCORE_DIR/log" --key "$work/auditor/box.pub" --witness "$work/auditor/witness.pub"
run trustcore-broker status
fails trustcore-witness status

printf '\nThe directories are in %s. Delete them when you are done looking.\n' "$work"
