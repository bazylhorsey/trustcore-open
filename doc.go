// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

// Package trustcore is the open trust layer for an AI assistant that works
// inside an office: the part that decides what the assistant may do, keeps a
// record nobody can quietly change, and lets someone outside check both.
//
// The pieces are separate packages:
//
//   - token: per-task grants an agent can carry but cannot widen.
//   - label: where every value came from, and how far it can be trusted.
//   - policy: the fixed rules that turn one requested action into run, ask a person, or refuse.
//   - broker: the one door every action goes through.
//   - quarantine: the boundary between the agent that plans and the agent that reads content.
//   - journal: the activity record format.
//   - logstore: the activity log on disk, as a standard tile-based transparency log.
//   - receipt: what a task leaves behind, checkable offline.
//   - audit: reads a log and replays it against the rules, sharing no code with the writer.
//   - egress: the published list of every place a box may connect to.
//   - attest: the design for tying all of this to a measured boot (not implemented yet).
//   - injection: a test set of hijack attempts, and the harness that runs them.
//   - simoffice: a pretend office for tests and demonstrations.
//
// The command trustcore-verify checks a log, a receipt or an egress manifest
// with nothing but the box's public key.
//
// Start with README.md and docs/threat-model.md.
package trustcore

// Version is the release this source tree belongs to.
const Version = "0.1.0"
