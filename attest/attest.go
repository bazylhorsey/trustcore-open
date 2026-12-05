// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

// Package attest sketches the attested-boot part of the design: a box gets
// its keys only after it proves what it booted.
//
// STATUS: design and data formats only. This release contains no TPM code
// and enforces nothing on real hardware. The types here fix the shape of the
// boot policy and the rule the key-release gate follows, so the rest of the
// system (receipts, the verifier) can refer to them. Do not rely on this
// package for security. See docs/attested-boot.md for the full design, its
// open questions and what has to be validated on the target hardware first.
//
// The idea in one paragraph: at power-on a box can start, but it cannot use
// anything that matters, because the disk holding the model, the documents
// and the log-signing key is encrypted and the box does not have the key.
// Firmware and the boot chain measure each stage into the TPM. The box
// presents a signed quote of those measurements. Only if they match the
// published policy for a release is the key released. No match, no key.
package attest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// PolicyType identifies version 1 of the boot policy format.
const PolicyType = "boot-policy/v1"

// Policy lists the measurements a box must show to count as running a
// given release. A vendor publishes one per release and hardware model.
type Policy struct {
	Type     string            `json:"type"`
	Release  string            `json:"release"`            // the software release these values describe
	Hardware string            `json:"hardware,omitempty"` // the hardware model they apply to
	PCRs     map[string]string `json:"pcrs"`               // TPM register number -> expected SHA-256 value, in hex

	raw      []byte
	expected Measurements
}

// Measurements are TPM register (PCR) values, SHA-256 bank, by register number.
type Measurements map[int][sha256.Size]byte

// Digest identifies a set of measurements. It is what a receipt carries in
// release.boot once attested boot is in place.
func (m Measurements) Digest() string {
	idx := make([]int, 0, len(m))
	for i := range m {
		idx = append(idx, i)
	}
	sort.Ints(idx)
	h := sha256.New()
	for _, i := range idx {
		v := m[i]
		fmt.Fprintf(h, "%d:%s\n", i, hex.EncodeToString(v[:]))
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// ParsePolicy reads and validates a boot policy.
func ParsePolicy(data []byte) (*Policy, error) {
	var p Policy
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("attest: not a valid boot policy: %w", err)
	}
	if p.Type != PolicyType {
		return nil, fmt.Errorf("attest: type must be %q, not %q", PolicyType, p.Type)
	}
	if strings.TrimSpace(p.Release) == "" {
		return nil, errors.New("attest: a boot policy must name the release it describes")
	}
	if len(p.PCRs) == 0 {
		return nil, errors.New("attest: a boot policy must list at least one register")
	}
	p.expected = Measurements{}
	for k, v := range p.PCRs {
		i, err := strconv.Atoi(k)
		if err != nil || i < 0 || i > 23 || strconv.Itoa(i) != k {
			return nil, fmt.Errorf("attest: %q is not a TPM register number (0 to 23)", k)
		}
		raw, err := hex.DecodeString(v)
		if err != nil || len(raw) != sha256.Size {
			return nil, fmt.Errorf("attest: register %d must be a SHA-256 value in hex", i)
		}
		p.expected[i] = [sha256.Size]byte(raw)
	}
	p.raw = append([]byte(nil), data...)
	return &p, nil
}

// Digest identifies this exact policy file.
func (p *Policy) Digest() string {
	sum := sha256.Sum256(p.raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Mismatch says which registers did not match a policy.
type Mismatch struct {
	Release   string
	Registers []int // registers that are missing or hold a different value
}

func (e *Mismatch) Error() string {
	parts := make([]string, len(e.Registers))
	for i, r := range e.Registers {
		parts[i] = strconv.Itoa(r)
	}
	return fmt.Sprintf("the boot measurements do not match release %s (registers %s)", e.Release, strings.Join(parts, ", "))
}

// Check compares measurements with the policy. Every register the policy
// lists must be present and equal. It returns nil or a *Mismatch.
func (p *Policy) Check(m Measurements) error {
	var bad []int
	for i, want := range p.expected {
		if got, ok := m[i]; !ok || got != want {
			bad = append(bad, i)
		}
	}
	if len(bad) > 0 {
		sort.Ints(bad)
		return &Mismatch{Release: p.Release, Registers: bad}
	}
	return nil
}

// Evidence is what a box presents to prove what it booted: a TPM quote over
// its registers, made fresh by a nonce the verifier chose, with what is
// needed to check it. The fields are placeholders for the formats chosen
// during hardware validation.
type Evidence struct {
	Quote       []byte // the TPM's signed statement of its register values, bound to the nonce
	Signature   []byte // signature by the TPM's attestation key
	EventLog    []byte // the boot event log, replayed by the verifier to explain the values
	Certificate []byte // certificate chain for the attestation key, back to the TPM maker
}

// Verifier checks evidence against a nonce and returns the measurements it
// vouches for. A real one validates the certificate chain, the quote's
// signature and nonce, and replays the event log. This release has none.
type Verifier interface {
	Verify(ctx context.Context, nonce []byte, e Evidence) (Measurements, error)
}

// ErrNotImplemented is returned by the parts of this package that wait on hardware validation.
var ErrNotImplemented = errors.New("attest: TPM evidence checking is not implemented in this release")

// Hardware is the Verifier that will check real TPM evidence. It is a stub.
type Hardware struct{}

// Verify always fails in this release.
func (Hardware) Verify(context.Context, []byte, Evidence) (Measurements, error) {
	return nil, ErrNotImplemented
}

// Gate is the rule for releasing a key: evidence is checked, the resulting
// measurements are compared with the policy, and only then is the key
// fetched. If anything fails the key function is never called.
type Gate struct {
	Policy   *Policy
	Verifier Verifier
	Key      func(ctx context.Context) ([]byte, error)
}

// Release returns the key if and only if the evidence satisfies the policy.
func (g Gate) Release(ctx context.Context, nonce []byte, e Evidence) ([]byte, error) {
	if g.Policy == nil || g.Verifier == nil || g.Key == nil {
		return nil, errors.New("attest: the gate is not fully configured")
	}
	if len(nonce) < 16 {
		return nil, errors.New("attest: the nonce must be at least 16 random bytes")
	}
	m, err := g.Verifier.Verify(ctx, nonce, e)
	if err != nil {
		return nil, fmt.Errorf("attest: no key released: %w", err)
	}
	if err := g.Policy.Check(m); err != nil {
		return nil, fmt.Errorf("attest: no key released: %w", err)
	}
	return g.Key(ctx)
}
