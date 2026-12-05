// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

package attest

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func value(s string) [32]byte { return sha256.Sum256([]byte(s)) }

func policyJSON(pcrs map[int]string) []byte {
	var parts []string
	for i, s := range pcrs {
		v := value(s)
		parts = append(parts, fmt.Sprintf(`"%d": "%x"`, i, v[:]))
	}
	return []byte(`{"type":"boot-policy/v1","release":"0.1.0","hardware":"example-128","pcrs":{` + strings.Join(parts, ",") + `}}`)
}

// claimed is a test-only Verifier that believes whatever it is told. It
// stands in for the hardware check so the gate's own rule can be tested.
type claimed struct {
	m   Measurements
	err error
}

func (c claimed) Verify(context.Context, []byte, Evidence) (Measurements, error) { return c.m, c.err }

func TestNoMatchNoKey(t *testing.T) {
	ctx := context.Background()
	p, err := ParsePolicy(policyJSON(map[int]string{0: "firmware", 7: "secure boot on", 11: "signed kernel image"}))
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 16)
	released := 0
	key := func(context.Context) ([]byte, error) { released++; return []byte("disk key"), nil }

	good := Measurements{0: value("firmware"), 7: value("secure boot on"), 11: value("signed kernel image"), 10: value("extra")}
	got, err := Gate{Policy: p, Verifier: claimed{m: good}, Key: key}.Release(ctx, nonce, Evidence{})
	if err != nil || string(got) != "disk key" || released != 1 {
		t.Fatalf("matching boot: %q, %v", got, err)
	}

	cases := map[string]Verifier{
		"a different kernel":      claimed{m: Measurements{0: value("firmware"), 7: value("secure boot on"), 11: value("other kernel")}},
		"secure boot turned off":  claimed{m: Measurements{0: value("firmware"), 7: value("secure boot off"), 11: value("signed kernel image")}},
		"a register left out":     claimed{m: Measurements{0: value("firmware"), 11: value("signed kernel image")}},
		"evidence that fails":     claimed{err: errors.New("bad quote signature")},
		"the real hardware check": Hardware{},
	}
	for name, v := range cases {
		if _, err := (Gate{Policy: p, Verifier: v, Key: key}).Release(ctx, nonce, Evidence{}); err == nil {
			t.Errorf("%s: a key was released", name)
		}
	}
	if released != 1 {
		t.Fatalf("the key function ran %d times; it must run only for a matching boot", released)
	}
	if _, err := (Gate{Policy: p, Verifier: claimed{m: good}, Key: key}).Release(ctx, []byte("short"), Evidence{}); err == nil {
		t.Fatal("a short nonce was accepted")
	}

	var mm *Mismatch
	err = p.Check(Measurements{0: value("firmware"), 7: value("x")})
	if !errors.As(err, &mm) || fmt.Sprint(mm.Registers) != "[7 11]" {
		t.Fatalf("mismatch: %v", err)
	}
	if !errors.Is(func() error { _, e := Hardware{}.Verify(ctx, nil, Evidence{}); return e }(), ErrNotImplemented) {
		t.Fatal("the hardware stub must say it is not implemented")
	}
}

func TestPolicyParsing(t *testing.T) {
	p, err := ParsePolicy(policyJSON(map[int]string{7: "a"}))
	if err != nil || !strings.HasPrefix(p.Digest(), "sha256:") {
		t.Fatal(err)
	}
	bad := []string{
		`{"type":"boot-policy/v9","release":"1","pcrs":{"7":"00"}}`,
		`{"type":"boot-policy/v1","release":"","pcrs":{"7":"` + strings.Repeat("00", 32) + `"}}`,
		`{"type":"boot-policy/v1","release":"1","pcrs":{}}`,
		`{"type":"boot-policy/v1","release":"1","pcrs":{"24":"` + strings.Repeat("00", 32) + `"}}`,
		`{"type":"boot-policy/v1","release":"1","pcrs":{"07":"` + strings.Repeat("00", 32) + `"}}`,
		`{"type":"boot-policy/v1","release":"1","pcrs":{"7":"abcd"}}`,
		`{"type":"boot-policy/v1","release":"1","pcrs":{"7":"` + strings.Repeat("00", 32) + `"},"extra":1}`,
	}
	for _, s := range bad {
		if _, err := ParsePolicy([]byte(s)); err == nil {
			t.Errorf("accepted %s", s)
		}
	}
	a := Measurements{0: value("a"), 7: value("b")}
	b := Measurements{7: value("b"), 0: value("a")}
	if a.Digest() != b.Digest() || a.Digest() == (Measurements{0: value("a")}).Digest() {
		t.Fatal("measurement digest")
	}
}
