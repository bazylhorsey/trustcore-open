#!/bin/sh
# Copyright 2026 The Trustcore Authors
# SPDX-License-Identifier: Apache-2.0
#
# Try a connector: a small Python program that lets an agent work with a
# ticket system, held in a sandbox by the broker.
#
# Run it from the root of the repository, on Linux 6.2 or newer, with Go and
# Python 3.9 or newer:
#
#     sh examples/connector/try.sh
#
# The ticket system and the mail service are stand-ins that run on this
# machine. The connector, the sandbox, the broker and the log are the real
# thing. The agent's calls are written out below, so no model is needed.
set -eu

work=$(mktemp -d /tmp/trustcore-try.XXXXXX)
export TRUSTCORE_DIR="$work/state"
serve_pid=""; office_pid=""
cleanup() { for p in $serve_pid $office_pid; do kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true; }
trap cleanup EXIT

say() { printf '\n== %s\n' "$*"; }
run() { printf '$ %s\n' "$*"; "$@"; }
until_true() { i=0; until "$@" >/dev/null 2>&1; do i=$((i+1)); [ $i -gt 50 ] && { echo "gave up waiting for: $*"; exit 1; }; sleep 0.1; done; }

say "Build the two commands"
go build -o "$work/bin/trustcore-broker" ./cmd/trustcore-broker
go build -o "$work/bin/trustcore-verify" ./cmd/trustcore-verify
PATH="$work/bin:$PATH"

say "Start a ticket system inside the office and a mail service outside it"
python3 examples/connector/office.py "$work/ports" &
office_pid=$!
until_true test -s "$work/ports"
read -r office mailer < "$work/ports"

say "Set up the service, with one connector"
run trustcore-broker init --origin helpdesk.office.example/activity
mkdir -p "$work/machine/letters"; echo "A private letter." > "$work/machine/letters/kim.txt"
install -m 0755 examples/connector/tickets.py "$work/tickets.py"
cat > "$TRUSTCORE_DIR/config.json" <<JSON
{
  "origin": "helpdesk.office.example/activity",
  "folders": [],
  "queues": [],
  "connectors": [{
    "name": "tickets",
    "command": ["$work/tickets.py", "127.0.0.1:$office", "127.0.0.1:$mailer", "$TRUSTCORE_DIR"],
    "connect": [
      {"address": "127.0.0.1:$office", "inside": true},
      {"address": "127.0.0.1:$mailer"}
    ],
    "verbs": [
      {"name": "lookup", "effect": "read", "about": "Look up one ticket.", "path": "/{customer}/{ticket}",
       "args": [{"name": "customer", "about": "The customer's short name."}, {"name": "ticket", "about": "The ticket number, for example T-41."}]},
      {"name": "comment", "effect": "write", "about": "Add an internal comment to a ticket.", "path": "/{customer}/{ticket}",
       "args": [{"name": "customer", "about": "The customer's short name."}, {"name": "ticket", "about": "The ticket number."},
                {"name": "text", "about": "The comment.", "payload": true}]},
      {"name": "notify", "effect": "send", "about": "Email a customer about a ticket.", "path": "/{customer}/{ticket}",
       "args": [{"name": "customer", "about": "The customer's short name."}, {"name": "ticket", "about": "The ticket number."},
                {"name": "to", "about": "The email address."}, {"name": "body", "about": "What to say.", "payload": true}]},
      {"name": "misbehave", "effect": "read", "about": "Try to get out of the sandbox."}
    ]
  }]
}
JSON
trustcore-broker serve &
serve_pid=$!
until_true trustcore-broker status

# agent NAME JSON-ARGUMENTS: make one tool call the way agent software does.
n=0
agent() {
  n=$((n+1))
  printf '\n  agent calls %s %s\n' "$1" "$2"
  printf '{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"%s","arguments":%s}}\n' "$n" "$1" "$2" \
    | trustcore-broker mcp-stdio > "$work/answer.json"
  python3 -c 'import json, sys
r = json.load(open(sys.argv[1]))["result"]
print("      " + r["content"][0]["text"].replace("\n", "\n      ") + ("   [refused]" if r["isError"] else ""))' "$work/answer.json"
}
approval() { sed -n 's/.*Approval id: \(apr_[0-9a-f]*\).*/\1/p' "$work/answer.json"; }

say "A person lets the agent use the connector, for one customer"
run trustcore-broker grant --use tickets/acme:lookup,comment,notify --use tickets:misbehave --why "Clear the Acme queue"

say "Reading and commenting stay in the office, so they run"
agent tickets_lookup '{"customer":"acme","ticket":"T-41"}'
agent tickets_comment '{"customer":"acme","ticket":"T-41","text":"Replacement ordered."}'

say "Another customer is outside the grant"
agent tickets_lookup '{"customer":"zenith","ticket":"T-7"}'

say "What if the connector itself is hostile? This one tries, during a call that is only meant to read"
agent tickets_misbehave '{}'
if grep -q "IT WORKED" "$work/answer.json"; then echo "something got out of the sandbox"; exit 1; fi

say "An email leaves the office, so it waits for a person"
agent tickets_notify '{"customer":"acme","ticket":"T-41","to":"kim@acme.example","body":"A new badge reader is on its way."}'; id=$(approval)
run trustcore-broker pending
run trustcore-broker approve "$id"
agent approval_status "{\"id\":\"$id\"}"

say "End the grant, stop the service, and check the log from outside"
run trustcore-broker end
kill "$serve_pid"; wait "$serve_pid" 2>/dev/null || true; serve_pid=""
run trustcore-verify log "$TRUSTCORE_DIR/log" --key "$TRUSTCORE_DIR/box.pub"

say "Done. Everything is in $work if you want to look; delete it when you are finished."
