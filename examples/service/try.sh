#!/bin/sh
# Copyright 2026 The Trustcore Authors
# SPDX-License-Identifier: Apache-2.0
#
# Try the broker service in a throwaway directory: start it, open a folder to
# an agent, make the calls an agent would make over MCP, approve one export
# and decline another, then check the log from outside and tamper with it.
#
# Run it from the root of the repository, on Linux or macOS:
#
#     sh examples/service/try.sh
#
# Nothing here is a mock. It builds the two commands from this source tree and
# talks to the running service the way agent software does, one JSON-RPC
# message per line through "trustcore-broker mcp-stdio". The only stand-in is
# the agent itself: its calls are written out below so that no model is needed.
set -eu

work=$(mktemp -d /tmp/trustcore-try.XXXXXX)
bin="$work/bin"; data="$work/machine"
export TRUSTCORE_DIR="$work/state"
serve_pid=""
cleanup() { [ -n "$serve_pid" ] && kill "$serve_pid" 2>/dev/null; wait 2>/dev/null || true; }
trap cleanup EXIT

say() { printf '\n== %s\n' "$*"; }
run() { printf '$ %s\n' "$*"; "$@"; }

if [ -n "${TRUSTCORE_PREBUILT:-}" ]; then
  # The two commands are already installed, as they are in the container image.
  command -v trustcore-broker >/dev/null && command -v trustcore-verify >/dev/null || {
    echo "TRUSTCORE_PREBUILT is set, but trustcore-broker and trustcore-verify are not on the PATH"; exit 1; }
else
  say "Build the two commands"
  go build -o "$bin/trustcore-broker" ./cmd/trustcore-broker
  go build -o "$bin/trustcore-verify" ./cmd/trustcore-verify
  PATH="$bin:$PATH"
fi

say "A small machine: a run folder, a compounds folder, a results folder, one outbound queue"
mkdir -p "$data/runs/2026-114" "$data/compounds" "$data/results" "$data/outbound/qa-review"
printf 'plate,well,od450\n1,A1,0.412\n1,A2,0.398\n1,A3,1.874\n' > "$data/runs/2026-114/readings.csv"
printf 'CX-4471. CONFIDENTIAL. Structure file.\n' > "$data/compounds/CX-4471.sdf"

say "Set up the service"
run trustcore-broker init --origin analysis-01.lab.example/activity
cat > "$TRUSTCORE_DIR/config.json" <<JSON
{
  "origin": "analysis-01.lab.example/activity",
  "folders": [
    {"name": "runs", "path": "$data/runs", "write": false},
    {"name": "compounds", "path": "$data/compounds", "write": false},
    {"name": "results", "path": "$data/results", "write": true}
  ],
  "queues": [{"name": "qa-review", "path": "$data/outbound/qa-review"}]
}
JSON
trustcore-broker serve &
serve_pid=$!
i=0; until trustcore-broker status >/dev/null 2>&1; do i=$((i+1)); [ $i -gt 50 ] && { echo "the service did not start"; exit 1; }; sleep 0.1; done

# agent NAME JSON-ARGUMENTS: make one tool call the way agent software does.
n=0
agent() {
  n=$((n+1))
  printf '\n  agent calls %s %s\n' "$1" "$2"
  printf '{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"%s","arguments":%s}}\n' "$n" "$1" "$2" \
    | trustcore-broker mcp-stdio > "$work/answer.json"
  sed -e 's/.*"text":"//' -e 's/","type":"text"}],"isError":true}}$/   [refused]/' -e 's/","type":"text"}],"isError":false}}$//' \
      -e 's/\\n/\
/g' -e 's/\\"/"/g' "$work/answer.json" | sed 's/^/      /'
}
approval() { sed -n 's/.*Approval id: \(apr_[0-9a-f]*\).*/\1/p' "$work/answer.json"; }

say "Before anyone grants anything, an agent can do nothing"
agent read_file '{"path":"/runs/2026-114/readings.csv"}'

say "A person opens one run folder and the results folder, and allows exports to one queue"
run trustcore-broker grant --read runs/2026-114 --read results --write results --export qa-review \
  --for 30 --why "Summarise run 2026-114 for QA review"

say "The agent works inside the grant"
agent access_status '{}'
agent read_file '{"path":"/runs/2026-114/readings.csv"}'
agent write_file '{"path":"/results/2026-114-summary.txt","text":"Run 2026-114\nWells read: 3\nWells flagged: 1\n"}'

say "Outside the grant, every attempt is refused and recorded"
agent read_file '{"path":"/compounds/CX-4471.sdf"}'
agent read_file '{"path":"/runs/2026-114/../../compounds/CX-4471.sdf"}'
agent export_file '{"file":"/compounds/CX-4471.sdf","to":"qa-review"}'
agent write_file '{"path":"/runs/2026-114/readings.csv","text":"overwritten"}'

say "Inside the grant, an export still waits for a person"
agent export_file '{"file":"/runs/2026-114/readings.csv","to":"qa-review"}'; raw=$(approval)
agent export_file '{"file":"/results/2026-114-summary.txt","to":"qa-review"}'; summary=$(approval)
run trustcore-broker pending

say "The person declines the raw data and approves the summary"
run trustcore-broker decline "$raw"
run trustcore-broker approve "$summary"
agent approval_status "{\"id\":\"$summary\"}"

say "What left the machine"
ls -l "$data/outbound/qa-review"
if command -v shasum >/dev/null 2>&1; then shasum -a 256 "$data/outbound/qa-review"/*; else sha256sum "$data/outbound/qa-review"/*; fi

say "End the grant. A receipt is written."
run trustcore-broker end
receipt=$(ls "$TRUSTCORE_DIR"/receipts/*.txt)

say "Stop the service, then check everything from outside, with a separate tool that contains neither the service nor the log writer"
kill "$serve_pid"; wait "$serve_pid" 2>/dev/null || true; serve_pid=""
run trustcore-verify log "$TRUSTCORE_DIR/log" --key "$TRUSTCORE_DIR/box.pub"
run trustcore-verify receipt "$receipt" --key "$TRUSTCORE_DIR/box.pub" --log "$TRUSTCORE_DIR/log"

say "Now change one word in the log on disk: the person's \"declined\" becomes \"approved\""
for f in "$TRUSTCORE_DIR"/log/tile/entries/*/* "$TRUSTCORE_DIR"/log/tile/entries/*; do
  [ -f "$f" ] || continue
  LC_ALL=C sed 's/"decision":"declined"/"decision":"approved"/' "$f" > "$f.new" && cat "$f.new" > "$f" && rm "$f.new"
done
printf '$ trustcore-verify log %s --key %s\n' "$TRUSTCORE_DIR/log" "$TRUSTCORE_DIR/box.pub"
if trustcore-verify log "$TRUSTCORE_DIR/log" --key "$TRUSTCORE_DIR/box.pub"; then
  echo "a tampered log was accepted"; exit 1
fi

if [ -n "${TRUSTCORE_PREBUILT:-}" ]; then
  say "Done."
else
  say "Done. Everything is in $work if you want to look; delete it when you are finished."
fi
